from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, inject

KEY = "X-Injected-Header-By"
VALUE = "CRLFuzz"

APPEND = ["", "crlfuzz", "?crlfuzz=", "#"]
ESCAPE = [
    "%00", "%0a", "%0a%20", "%0d", "%0d%09", "%0d%0a", "%0d%0a%09", "%0d%0a%20",
    "%0d%20", "%20", "%20%0a", "%20%0d", "%20%0d%0a", "%23%0a", "%23%0d",
    "%23%0d%0a", "%25%30", "%25%30%61", "%2e%2e%2f%0d%0a", "%2f%2e%2e%0d%0a",
    "%2f..%0d%0a", "%3f", "%3f%0a", "%3f%0d", "%3f%0d%0a",
    "%e5%98%8a%e5%98%8d", "%e5%98%8a%e5%98%8d%0a", "%e5%98%8a%e5%98%8d%0d",
    "%e5%98%8a%e5%98%8d%0d%0a", "%u000a", "%u000d",
]
# Already decoded; values aren't URL-decoded again like paths
VALUE_ESCAPE = ["\r\n", "\n", "%0d%0a", "%0a", "%E5%98%8A%E5%98%8D"]

MAX_URLS = 15
MAX_POSITIONS = 40


@Module(dependencies=["parameter-discovery"],
        description="Tests URL paths and query/body/header positions for CRLF header injection (crlfuzz payloads)",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def CrlfCheck(target, context):
    Findings, Seen = [], set()

    # 1) Path-based
    Urls = TargetUrls(context, target)[:MAX_URLS]
    Tasks = [(Link, CandidatePayload) for Link in Urls for CandidatePayload in Payloads(Link)]
    if Tasks:
        with ThreadPoolExecutor(max_workers=min(context.concurrency, 30)) as Pool:
            Futures = {Pool.submit(ProbeUrl, Payload, context.rate): (Url, Payload) for Url, Payload in Tasks}
            for Future in as_completed(Futures):
                Url, Payload = Futures[Future]
                if Url in Seen:
                    continue
                try:
                    if Future.result():
                        Seen.add(Url)
                        Findings.append(Finding("CRLF header injection (path)", Url, severity="high",
                                                module="crlf-check", evidence=f"Injected via: {Payload}"))
                except Exception:
                    continue

    # 2) Value-based (positions)
    Positions = inject.PositionsFor(context, ParameterUrls(context, target))[:MAX_POSITIONS]
    if Positions:
        with ThreadPoolExecutor(max_workers=min(context.concurrency, 30)) as Pool:
            Futures = {Pool.submit(ProbePosition, Position, context.rate): Position for Position in Positions}
            for Future in as_completed(Futures):
                Position = Futures[Future]
                Method, Url = Position.Base()
                Key = (Url.split("?")[0], Position.label)
                if Key in Seen:
                    continue
                try:
                    Hit = Future.result()
                except Exception:
                    continue
                if Hit:
                    Seen.add(Key)
                    Findings.append(Finding(f"CRLF header injection: {Position.label}", Url, severity="high",
                                            module="crlf-check", evidence=f"Injected via value payload: {Hit}"))
    return Findings


def ProbeUrl(url, rate):
    return MarkerInHeaders(http.Get(url, timeout=8, rate=rate))


def ProbePosition(position, rate):
    for Escape in VALUE_ESCAPE:
        Payload = f"{position.value}{Escape}{KEY}: {VALUE}"
        if MarkerInHeaders(position.Send(http, Payload, timeout=8, rate=rate)):
            return Payload
    return None


def MarkerInHeaders(response):
    if not response.status:
        return False
    for HeaderName, HeaderValue in (response.headers or {}).items():
        if HeaderName.lower() == KEY.lower() and VALUE.lower() in str(HeaderValue).lower():
            return True
    return False


def Payloads(url):
    Base = url if url.endswith("/") else url + "/"
    return [f"{Base}{Prefix}{EscapeSequence}{KEY}%3a%20{VALUE}" for Prefix in APPEND for EscapeSequence in ESCAPE]


def TargetUrls(context, host):
    Base = host if host.startswith("http") else f"https://{host}"
    Seen, Out = set(), []
    for Link in [Base] + context.Assets(kind="url", source=host):
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out


def ParameterUrls(context, host):
    Seen, Out = set(), []
    Urls = context.Assets(kind="parameter", source=host) \
        + [Link for Link in context.Assets(kind="url", source=host) if "?" in Link]
    if "?" in host:
        Urls.append(host)
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out
