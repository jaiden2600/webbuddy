import secrets
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

# Headers whose reflected value proves the back-end trusts an attacker-set host.
# Each entry is (header, valuetemplate) where {marker} is replaced per request.
POISON_HEADERS = [
    ("X-Forwarded-Host",     "{marker}"),
    ("X-Forwarded-Server",   "{marker}"),
    ("X-Host",               "{marker}"),
    ("X-HTTP-Host-Override", "{marker}"),
    ("Forwarded",            "host={marker}"),
    ("X-Forwarded-Scheme",   "{marker}"),
    ("X-Original-URL",       "http://{marker}/foo"),
    ("X-Rewrite-URL",        "http://{marker}/foo"),
    ("Host",                 "{marker}"),
]

# Override headers point the app at a whole other URL; reflection there is highest impact
OVERRIDE_HEADERS = {"X-Original-URL", "X-Rewrite-URL"}

# Response headers that mean a cache sits in front -- a reflected host becomes stored XSS/redirect for every visitor
CACHE_INDICATORS = ("x-cache", "cf-cache-status", "x-cache-hits", "x-proxy-cache", "age", "x-served-by")


@Module(dependencies=["http-probe"],
        description="Sends attacker-controlled Host / X-Forwarded-Host headers and checks if the injected host is reflected",
        options=[Option("target", "Test only this URL instead of the discovered host")])
def HostHeaderInjection(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Host = urllib.parse.urlparse(Url).hostname or ""
    if not Host:
        return []

    Baseline = http.Get(Url, timeout=12, rate=context.rate)
    if not Baseline.status:
        return []
    Cached = IsCacheable(Baseline)

    Findings = []
    for Header, Template in POISON_HEADERS:
        Marker = f"whb{secrets.token_hex(4)}.example.com"
        Value = Template.format(marker=Marker)
        Response = http.Get(Url, headers={Header: Value}, timeout=12, rate=context.rate, redirects=False)
        if not Response.status:
            continue
        Where = Reflected(Response, Marker)
        if Where:
            Findings.append(MakeFinding(Url, Header, Value, Where, Cached))
    return Findings


# Where the injected host came back; empty string means not reflected
def Reflected(response, marker: str) -> str:
    Location = response.headers.get("location", "")
    if marker in Location:
        return f"Location header ({Location!r})"
    for Name in ("content-location", "link", "refresh", "set-cookie"):
        if marker in (response.headers.get(Name, "") or ""):
            return f"{Name} response header"
    if marker in (response.text or ""):
        # Reflected inside an absolute URL is more actionable than a bare string
        if f"//{marker}" in response.text or f"://{marker}" in response.text:
            return "absolute URL in response body"
        return "response body"
    return ""


def IsCacheable(response) -> bool:
    for Name in CACHE_INDICATORS:
        if Name in response.headers:
            return True
    CacheControl = (response.headers.get("cache-control", "") or "").lower()
    return "public" in CacheControl or "max-age" in CacheControl


def MakeFinding(url: str, header: str, value: str, where: str, cached: bool):
    HighImpact = header in OVERRIDE_HEADERS or where.startswith("Location") or where.startswith("absolute")
    Severity = "high" if (HighImpact or cached) else "medium"
    Note = " Response is cacheable, so the poisoned host may be served to other users." if cached else ""
    Evidence = (f"Injected {header}: {value!r} was reflected in {where}. "
                f"Host trust is attacker-controlled -- usable for password-reset poisoning, "
                f"open redirect, or cache poisoning.{Note}")
    return Finding(f"Host header injection via {header}", url, severity=Severity,
                   module="host-header-injection", key=header, evidence=Evidence)
