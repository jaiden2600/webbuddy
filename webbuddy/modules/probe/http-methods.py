import secrets
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

# Methods that are noteworthy when a server admits to supporting them
DANGEROUS_METHODS = {
    "PUT": ("high", "arbitrary file upload / resource creation"),
    "DELETE": ("high", "resource deletion"),
    "TRACE": ("medium", "cross-site tracing (XST), can leak HttpOnly cookies"),
    "TRACK": ("medium", "cross-site tracing (XST) variant"),
    "CONNECT": ("medium", "proxying through the server"),
    "PATCH": ("low", "partial resource modification"),
    "PROPFIND": ("medium", "WebDAV enabled -- directory/property listing"),
    "PROPPATCH": ("medium", "WebDAV enabled"),
    "MKCOL": ("medium", "WebDAV collection creation"),
    "COPY": ("medium", "WebDAV copy"),
    "MOVE": ("high", "WebDAV move/rename"),
    "LOCK": ("low", "WebDAV locking"),
    "UNLOCK": ("low", "WebDAV locking"),
}
ARBITRARY_METHOD = "WEBBUDDY"


@Module(dependencies=["http-probe"],
        description="Enumerates allowed HTTP methods and tests TRACE/PUT/arbitrary verbs for XST and access-control bypass",
        options=[Option("target", "Test only this URL instead of the discovered host")])
def HttpMethods(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Parsed = urllib.parse.urlparse(Url)
    if not Parsed.hostname:
        return []

    Baseline = http.Request("GET", Url, timeout=12, rate=context.rate, redirects=False)
    if not Baseline.status:
        return []

    Findings = []
    Findings += AdvertisedMethods(Url, context.rate)
    Findings += TraceCheck(Url, context.rate)
    Findings += PutCheck(Parsed, context.rate)
    Findings += ArbitraryVerbCheck(Url, Baseline, context.rate)
    return Findings


# OPTIONS advertises supported methods; advertised is not proof of exploitable, so these are leads
def AdvertisedMethods(url: str, rate: float):
    Response = http.Request("OPTIONS", url, timeout=12, rate=rate, redirects=False)
    Allow = (Response.headers.get("allow", "") or "").upper()
    if not Allow:
        return []
    Methods = {Method.strip() for Method in Allow.split(",") if Method.strip()}
    Flagged = sorted(Methods & set(DANGEROUS_METHODS))
    Findings = [Finding("Allowed HTTP methods (OPTIONS)", url, severity="info", module="http-methods",
                        key="options", evidence=f"Server Allow header: {', '.join(sorted(Methods))}")]
    for Method in Flagged:
        Severity, Impact = DANGEROUS_METHODS[Method]
        Findings.append(Finding(f"Potentially dangerous method advertised: {Method}", url,
                                severity="low" if Severity == "high" else Severity, module="http-methods",
                                key=f"advertised:{Method}",
                                evidence=f"OPTIONS advertises {Method} ({Impact}). Advertised only -- confirm it works."))
    return Findings


def TraceCheck(url: str, rate: float):
    Marker = secrets.token_hex(6)
    Response = http.Request("TRACE", url, headers={"X-Webbuddy-Trace": Marker}, timeout=12, rate=rate, redirects=False)
    if Response.status == 200 and Marker in (Response.text or ""):
        return [Finding("HTTP TRACE enabled (Cross-Site Tracing)", url, severity="medium", module="http-methods",
                        key="trace", evidence="TRACE echoed the request back, including custom headers. "
                                              "Combined with an injection vector this leaks HttpOnly cookies (XST).")]
    return []


# PUT a probe to a NEW random path (never overwrites), confirm by reading it back, then clean up
def PutCheck(parsed, rate: float):
    Marker = secrets.token_hex(12)
    Name = f"webbuddy-{secrets.token_hex(6)}.txt"
    PutUrl = urllib.parse.urlunparse(parsed._replace(path="/" + Name, query="", fragment=""))
    Body = f"webbuddy-put-test-{Marker}"
    Response = http.Request("PUT", PutUrl, data=Body, headers={"Content-Type": "text/plain"},
                            timeout=12, rate=rate, redirects=False)
    if Response.status not in (200, 201, 204):
        return []
    Confirm = http.Request("GET", PutUrl, timeout=12, rate=rate, redirects=False)
    Verified = Confirm.status == 200 and Marker in (Confirm.text or "")
    # Remove our uploaded file; only ever deletes what we just created
    http.Request("DELETE", PutUrl, timeout=12, rate=rate, redirects=False)
    if Verified:
        return [Finding("HTTP PUT allows arbitrary file upload", PutUrl, severity="high", module="http-methods",
                        key="put", evidence=f"PUT created {PutUrl} and it was retrievable with our content -- "
                                            f"arbitrary file write, often a path to web-shell RCE. Test file was deleted.")]
    return []


# A made-up verb that returns 200 where GET was denied is a verb-based access control bypass (CAPEC-274).
# The both-200 case is skipped: it is indistinguishable from a server that just answers 200 to everything.
def ArbitraryVerbCheck(url: str, baseline, rate: float):
    if baseline.status not in (401, 403):
        return []
    Response = http.Request(ARBITRARY_METHOD, url, timeout=12, rate=rate, redirects=False)
    if Response.status == 200:
        return [Finding(f"HTTP verb tampering bypasses access control ({ARBITRARY_METHOD})", url,
                        severity="high", module="http-methods", key="arbitrary",
                        evidence=f"GET returned {baseline.status} but a made-up method {ARBITRARY_METHOD!r} returned "
                                 f"HTTP 200 -- verb-based authentication/authorization can be bypassed.")]
    return []
