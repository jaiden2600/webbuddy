import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

MAX_URLS = 40
WAF_STRINGS = ("The requested URL was rejected",)

# Tried as path suffix and prefix
PATH_TRICKS = [
    "%2e/", "/.", "//", "/./", "/..;/", "..;/", ";/", "/;/", "%20", "%09", "%23",
    "..%2f", "/*", ".html", ".json", ".php",
]

# header -> value; {path} is replaced with the request path
HEADER_TRICKS = {
    "X-Original-URL":            "{path}",
    "X-Rewrite-Url":             "{path}",
    "X-Forwarded-For":           "127.0.0.1",
    "X-Forwarded-Host":          "127.0.0.1",
    "X-Custom-IP-Authorization": "127.0.0.1",
    "X-Forwarded-Port":          "80",
    "X-Real-Ip":                 "127.0.0.1",
    "Client-IP":                 "127.0.0.1",
    "X-Host":                    "127.0.0.1",
    "Referer":                   "127.0.0.1",
}


@Module(dependencies=["http-probe"],
        description="Tries path/header tricks to bypass 403/401 responses on discovered URLs")
def Bypass403(target, context):
    Urls = TargetUrls(context, target)[:MAX_URLS]
    if not Urls:
        return []
    Workers = min(context.concurrency, 30)

    Protected = []
    with ThreadPoolExecutor(max_workers=Workers) as Pool:
        Futures = {Pool.submit(http.Get, Link, None, None, 8, context.rate): Link for Link in Urls}
        for Future in as_completed(Futures):
            Url = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if Response.status in (401, 403):
                Protected.append(Url)

    Findings = []
    for Url in Protected:
        Hit = TryBypass(Url, context.rate, Workers)
        if Hit:
            Findings.append(Finding(f"403/401 bypass on {Url}", Url, severity="medium",
                                    module="bypass-403", evidence=Hit))
    return Findings


def TryBypass(url, rate, workers):
    Parsed = urllib.parse.urlparse(url)
    Root = f"{Parsed.scheme}://{Parsed.netloc}"
    Path = Parsed.path.strip("/")
    RequestPath = "/" + Path

    Signatures = []  # (method, url, headers)
    for Trick in PATH_TRICKS:
        Signatures.append(("GET", f"{Root}/{Path}{Trick}", None))
        # extension tricks (.html/.json/...) only make sense as a suffix
        if not Trick.startswith("."):
            Signatures.append(("GET", f"{Root}/{Trick.strip('/')}/{Path}", None))
    for Key, Value in HEADER_TRICKS.items():
        Signatures.append(("GET", f"{Root}/{Path}", {Key: Value.replace("{path}", RequestPath)}))
    Signatures.append(("POST", f"{Root}/{Path}", {"Content-Length": "0"}))
    Signatures.append(("TRACE", f"{Root}/{Path}", None))

    with ThreadPoolExecutor(max_workers=min(workers, len(Signatures))) as Pool:
        Futures = {Pool.submit(ProbeSignature, Method, Link, HeaderSet, rate): (Method, Link, HeaderSet) for Method, Link, HeaderSet in Signatures}
        for Future in as_completed(Futures):
            Method, Link, Headers = Futures[Future]
            try:
                Status = Future.result()
            except Exception:
                continue
            if Status:
                Label = f"{Method} {Link}"
                if Headers:
                    HeaderName = next(iter(Headers))
                    Label = f"{Method} {Link} [{HeaderName}: {Headers[HeaderName]}]"
                return f"{Status} via {Label}"
    return None


def ProbeSignature(method, url, headers, rate):
    Probed = http.Request(method, url, headers=headers, timeout=8, rate=rate)
    if not Probed.status or str(Probed.status)[0] == "4":
        return None
    if any(Marker in Probed.text for Marker in WAF_STRINGS):
        return None
    return Probed.status


def TargetUrls(context, host):
    Base = host if host.startswith("http") else f"https://{host}"
    Seen, Out = set(), []
    Urls = [Base] + context.Assets(kind="url", source=host) + context.Assets(kind="api_endpoint", source=host)
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out
