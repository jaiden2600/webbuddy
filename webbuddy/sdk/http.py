# Global proxy/cookie/header/TLS config, set once per scan by Configure()

import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import webbuddy.core.helpers as helpers


# Case-insensitive header map; repeated headers joined with ", "
class Headers(dict):
    def __init__(self, source=None):
        super().__init__()
        self.repeated: dict[str, list[str]] = {}
        for Key, Value in (source.items() if source is not None else []):
            Existing = self.FindKey(Key)
            if Existing is None:
                dict.__setitem__(self, Key, Value)
            else:
                dict.__setitem__(self, Existing, f"{dict.__getitem__(self, Existing)}, {Value}")
            self.repeated.setdefault(Key.lower(), []).append(Value)

    def FindKey(self, name: str) -> str | None:
        Lowered = str(name).lower()
        for Key in dict.keys(self):
            if Key.lower() == Lowered:
                return Key
        return None

    def __getitem__(self, name):
        Key = self.FindKey(name)
        if Key is None:
            raise KeyError(name)
        return dict.__getitem__(self, Key)

    def __contains__(self, name) -> bool:
        return self.FindKey(name) is not None

    def get(self, name, default=None):
        Key = self.FindKey(name)
        return default if Key is None else dict.__getitem__(self, Key)

    # Every value of a repeated header, e.g. Set-Cookie
    def GetAll(self, name: str) -> list[str]:
        return list(self.repeated.get(str(name).lower(), []))


class Response:
    def __init__(self, status: int, headers: Headers, text: str, url: str):
        self.status = status
        self.headers = headers
        self.text = text
        self.url = url


# Surface 3xx responses instead of following them
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *arguments, **keywords):
        return None


# Follow redirects only into scope; otherwise surface the 3xx
class ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, location):
        IsExternal = getattr(request, "isexternal", False)
        if not IsAllowed(location, IsExternal):
            return None
        Redirected = super().redirect_request(request, response, code, message, headers, location)
        if Redirected is not None:
            Redirected.isexternal = IsExternal
        return Redirected


DEFAULT_HEADERS: dict = {}
DEFAULT_COOKIE: str = ""
PROXY: str | None = None
IS_INSECURE: bool = False
OPENER = urllib.request.build_opener(ScopedRedirect)
NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirect)

# ScopeFilter for the run; None allows everything
SCOPE = None
# Out-of-scope host -> refused request count
BLOCKED: dict = {}

# Per-host hold-off after 429/503, honouring Retry-After
BACKOFF: dict = {}
BACKOFF_LOCK = threading.Lock()
MAX_BACKOFF = 30.0
DEFAULT_BACKOFF = 5.0

# Per-host pacing (--rate) and in-flight cap (--host-limit), shared by all threads
DEFAULT_HOST_LIMIT = 10
HOST_LIMIT = DEFAULT_HOST_LIMIT
NEXT_SLOT: dict = {}
HOST_GATES: dict = {}
HOST_LOCK = threading.Lock()


def Configure(proxy: str | None = None, cookies: dict | None = None, headers: dict | None = None,
              insecure: bool = False, scope=None, limit: int | None = None) -> None:
    global DEFAULT_HEADERS, DEFAULT_COOKIE, PROXY, IS_INSECURE, OPENER, NO_REDIRECT_OPENER
    global SCOPE, HOST_LIMIT
    with BACKOFF_LOCK:
        BACKOFF.clear()
    with HOST_LOCK:
        NEXT_SLOT.clear()
        HOST_GATES.clear()
        BLOCKED.clear()
    DEFAULT_HEADERS = dict(headers or {})
    DEFAULT_COOKIE = "; ".join(f"{Key}={Value}" for Key, Value in (cookies or {}).items())
    PROXY = proxy or None
    IS_INSECURE = bool(insecure)
    SCOPE = scope if scope is not None and getattr(scope, "data", None) else None
    HOST_LIMIT = max(1, int(limit or DEFAULT_HOST_LIMIT))

    Handlers = []
    if PROXY:
        Handlers.append(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
    if IS_INSECURE:
        SslContext = ssl.create_default_context()
        SslContext.check_hostname = False
        SslContext.verify_mode = ssl.CERT_NONE
        Handlers.append(urllib.request.HTTPSHandler(context=SslContext))

    OPENER = urllib.request.build_opener(ScopedRedirect, *Handlers)
    NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirect, *Handlers)


# Third-party sources (crt.sh, search engines) bypass scope; targets must be in it
def IsAllowed(url: str, isExternal: bool = False) -> bool:
    if isExternal or SCOPE is None:
        return True
    Host = urllib.parse.urlparse(url).hostname or ""
    if Host and SCOPE.IsInScope(url):
        return True
    with HOST_LOCK:
        BLOCKED[Host or url] = BLOCKED.get(Host or url, 0) + 1
    return False


# Wait for this host's next --rate slot
def Pace(host: str, rate: float) -> None:
    if rate <= 0 or not host:
        return
    with HOST_LOCK:
        Now = time.monotonic()
        Slot = max(Now, NEXT_SLOT.get(host, 0.0))
        NEXT_SLOT[host] = Slot + rate
    if Slot > Now:
        time.sleep(Slot - Now)


def Gate(host: str) -> threading.BoundedSemaphore:
    with HOST_LOCK:
        return HOST_GATES.setdefault(host, threading.BoundedSemaphore(HOST_LIMIT))


# Current config for modules that build their own client
def Snapshot() -> dict:
    return {"proxy": PROXY, "insecure": IS_INSECURE, "headers": dict(DEFAULT_HEADERS),
            "cookie": DEFAULT_COOKIE}


# Snapshot as -H/-proxy flags for ProjectDiscovery tools
def ToolArguments(config: dict) -> list[str]:
    Arguments = []
    for Key, Value in (config.get("headers") or {}).items():
        Arguments += ["-H", f"{Key}: {Value}"]
    if config.get("cookie"):
        Arguments += ["-H", f"Cookie: {config['cookie']}"]
    if config.get("proxy"):
        Arguments += ["-proxy", config["proxy"]]
    return Arguments


def WaitBackoff(host: str) -> None:
    if not host:
        return
    with BACKOFF_LOCK:
        Until = BACKOFF.get(host, 0.0)
    Remaining = Until - time.time()
    if Remaining > 0:
        time.sleep(min(Remaining, MAX_BACKOFF))


def NoteThrottle(host: str, status: int, headers) -> None:
    if not host or status not in (429, 503):
        return
    Delay = DEFAULT_BACKOFF
    RetryAfter = None
    for Key, Value in (headers or {}).items():
        if Key.lower() == "retry-after":
            RetryAfter = Value
            break
    if RetryAfter:
        try:
            Delay = float(RetryAfter)
        except (TypeError, ValueError):
            Delay = DEFAULT_BACKOFF
    Delay = min(max(Delay, 1.0), MAX_BACKOFF)
    with BACKOFF_LOCK:
        BACKOFF[host] = max(BACKOFF.get(host, 0.0), time.time() + Delay)


# Defaults first, caller headers win (case-insensitive); third parties get no session
def MergeHeaders(headers: dict | None, isExternal: bool = False) -> dict:
    Merged: dict = {}

    def Put(key, value):
        for Existing in [Name for Name in Merged if Name.lower() == key.lower()]:
            del Merged[Existing]
        Merged[key] = value

    if not isExternal:
        for Key, Value in DEFAULT_HEADERS.items():
            Put(Key, Value)
        if DEFAULT_COOKIE:
            Put("Cookie", DEFAULT_COOKIE)
    for Key, Value in (headers or {}).items():
        Put(Key, Value)
    return Merged


def Get(url: str, parameters: dict | None = None, headers: dict | None = None, timeout: float = 15,
        rate: float = 0.0, redirects: bool = True, isExternal: bool = False) -> Response:
    return Request("GET", url, parameters, None, headers, timeout, rate, redirects, isExternal)


def Post(url: str, data=None, parameters: dict | None = None, headers: dict | None = None,
         timeout: float = 15, rate: float = 0.0, redirects: bool = True, isExternal: bool = False) -> Response:
    return Request("POST", url, parameters, data, headers, timeout, rate, redirects, isExternal)


# Ctrl+C sets a flag instead of raising; surface it here
def StopIfInterrupted() -> None:
    if helpers.IS_INTERRUPTED:
        raise KeyboardInterrupt


def GetBytes(url: str, headers: dict | None = None, timeout: float = 15,
             rate: float = 0.0) -> tuple[int, bytes | None]:
    StopIfInterrupted()
    if not IsAllowed(url):
        return 0, None
    Host = urllib.parse.urlparse(url).hostname or ""
    Pace(Host, rate)
    WaitBackoff(Host)
    Prepared = urllib.request.Request(url, method="GET", headers=MergeHeaders(headers))
    try:
        with Gate(Host), OPENER.open(Prepared, timeout=timeout) as Opened:
            NoteThrottle(Host, Opened.status, Opened.headers)
            return Opened.status, Opened.read()
    except urllib.error.HTTPError as Error:
        NoteThrottle(Host, Error.code, Error.headers)
        return Error.code, Error.read()
    except Exception:
        return 0, None


def Request(method: str, url: str, parameters: dict | None = None, data=None, headers: dict | None = None,
            timeout: float = 15, rate: float = 0.0, redirects: bool = True,
            isExternal: bool = False) -> Response:
    StopIfInterrupted()

    Full = url
    if parameters:
        Separator = "&" if "?" in url else "?"
        Full = f"{url}{Separator}{urllib.parse.urlencode(parameters)}"

    Body = None
    if isinstance(data, dict):
        Body = urllib.parse.urlencode(data).encode()
    elif isinstance(data, str):
        Body = data.encode()
    elif data is not None:
        Body = data

    if not IsAllowed(Full, isExternal):
        return Response(0, Headers(), "", Full)
    Host = urllib.parse.urlparse(Full).hostname or ""
    Pace(Host, rate)
    WaitBackoff(Host)

    Prepared = urllib.request.Request(Full, data=Body, method=method, headers=MergeHeaders(headers, isExternal))
    Prepared.isexternal = isExternal
    Open = (OPENER if redirects else NO_REDIRECT_OPENER).open
    try:
        with Gate(Host), Open(Prepared, timeout=timeout) as Opened:
            Text = Opened.read().decode(errors="ignore")
            NoteThrottle(Host, Opened.status, Opened.headers)
            return Response(Opened.status, Headers(Opened.headers), Text, Opened.geturl())
    except urllib.error.HTTPError as Error:
        # Error statuses and unfollowed 3xx are still results
        try:
            Text = Error.read().decode(errors="ignore")
        except Exception:
            Text = ""
        NoteThrottle(Host, Error.code, Error.headers)
        return Response(Error.code, Headers(Error.headers), Text, Full)
    except Exception:
        # Refused / DNS / timeout
        return Response(0, Headers(), "", Full)
