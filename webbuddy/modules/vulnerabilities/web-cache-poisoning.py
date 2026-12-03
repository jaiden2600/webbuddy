import secrets
import time
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

# Unkeyed headers: not part of the cache key, but can change the cached response
POISON_HEADERS = [
    "X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Forwarded-Port",
    "X-Host", "X-Forwarded-Server", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-For",
]

# Unkeyed query parameters that some back-ends reflect but caches ignore
POISON_PARAMETERS = ["utm_source", "callback", "lang", "cb", "ref"]

# Header names that reveal a cache and whether a response was a hit
CACHE_INDICATORS = ("x-cache", "cf-cache-status", "x-cache-hits", "x-proxy-cache",
                    "x-served-by", "age", "x-varnish", "fastly-debug-path")
HIT_TOKENS = ("hit", "cached")

# Dynamic-page path confusions that can trick a cache into storing it as a static file
DECEPTION_APPENDS = [
    "/nonexistent.css", "/%2e%2e/nonexistent.css", "/..%2fnonexistent.css",
    ";nonexistent.css", "%0anonexistent.css", "%00nonexistent.css",
    "%3bnonexistent.css", "%23nonexistent.css",
]


@Module(dependencies=["http-probe"],
        description="Tests unkeyed headers/parameters and path confusion for web cache poisoning and deception",
        options=[Option("target", "Test only this URL instead of the discovered host")])
def WebCachePoisoning(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Host = urllib.parse.urlparse(Url).hostname or ""
    if not Host:
        return []

    Baseline = CacheBustGet(Url, {}, context.rate)
    if not Baseline or not Baseline.status or Baseline.status >= 400:
        return []
    Indicator = CacheIndicator(Baseline)

    Findings = []
    Findings += HeaderPoisoning(Url, Indicator, context)
    Findings += ParameterPoisoning(Url, Indicator, context)
    Findings += CacheDeception(Url, Baseline, Indicator, context)
    return Findings


def HeaderPoisoning(url: str, indicator: str, context):
    Findings = []
    for Header in POISON_HEADERS:
        Marker = f"wcp{secrets.token_hex(4)}.example.com"
        Buster = secrets.token_hex(6)
        Poisoned = CacheBustGet(url, {Header: Marker}, context.rate, buster=Buster)
        if not Poisoned or Marker not in (Poisoned.text or ""):
            continue  # not reflected -> cannot poison
        # Replay the same cache key WITHOUT the header; if the marker survives the cache stored our value
        Clean = CacheBustGet(url, {}, context.rate, buster=Buster)
        if Clean and Marker in (Clean.text or "") and CacheHit(Clean, indicator):
            Findings.append(Finding(f"Web cache poisoning via unkeyed header {Header}", url,
                                    severity="high", module="web-cache-poisoning", key=Header,
                                    evidence=f"{Header}: {Marker} was reflected and persisted in a cached "
                                             f"response served to a request that did not send the header."))
        elif Clean and Marker in (Clean.text or ""):
            Findings.append(Finding(f"Unkeyed header {Header} reflected (cache poisoning candidate)", url,
                                    severity="medium", module="web-cache-poisoning", key=Header,
                                    evidence=f"{Header}: {Marker} reflected and still present on header-less replay, "
                                             f"but no cache-hit indicator confirmed storage."))
    return Findings


def ParameterPoisoning(url: str, indicator: str, context):
    Findings = []
    for Parameter in POISON_PARAMETERS:
        Marker = f"wcp{secrets.token_hex(4)}"
        Buster = secrets.token_hex(6)
        Poisoned = CacheBustGet(url, {}, context.rate, buster=Buster, extra={Parameter: Marker})
        if not Poisoned or Marker not in (Poisoned.text or ""):
            continue
        Clean = CacheBustGet(url, {}, context.rate, buster=Buster)
        if Clean and Marker in (Clean.text or "") and CacheHit(Clean, indicator):
            Findings.append(Finding(f"Web cache poisoning via unkeyed parameter {Parameter}", url,
                                    severity="high", module="web-cache-poisoning", key=f"param:{Parameter}",
                                    evidence=f"?{Parameter}={Marker} was reflected and persisted in a cached "
                                             f"response served to a request without the parameter."))
    return Findings


def CacheDeception(url: str, baseline, indicator: str, context):
    Base = url.split("?", 1)[0].rstrip("/")
    BaselineBody = baseline.text or ""
    if not BaselineBody:
        return []
    for Append in DECEPTION_APPENDS:
        Target = Base + Append
        First = http.Get(Target, timeout=12, rate=context.rate)
        if not First.status or First.status != baseline.status or (First.text or "") != BaselineBody:
            continue  # the static-looking path must still serve the dynamic page
        time.sleep(1)  # let Age advance so a hit is distinguishable from a miss
        Second = http.Get(Target, timeout=12, rate=context.rate)
        if Second.status == baseline.status and (Second.text or "") == BaselineBody and CacheHit(Second, indicator):
            return [Finding("Web cache deception (dynamic page cached as static)", Target,
                            severity="high", module="web-cache-poisoning", key="deception",
                            evidence=f"Appending {Append!r} served the authenticated/dynamic page body and the "
                                     f"cache stored it. A request for this URL is served from cache to anyone.")]
    return []


# GET with a unique cachebuster so tests never poison the real cache key other users share
def CacheBustGet(url: str, headers: dict, rate: float, buster: str = "", extra: dict | None = None):
    Buster = buster or secrets.token_hex(6)
    Parsed = urllib.parse.urlparse(url)
    Query = urllib.parse.parse_qsl(Parsed.query)
    Query.append(("wcpbust", Buster))
    for Key, Value in (extra or {}).items():
        Query.append((Key, Value))
    Full = Parsed._replace(query=urllib.parse.urlencode(Query)).geturl()
    return http.Get(Full, headers=headers or None, timeout=12, rate=rate)


def CacheIndicator(response) -> str:
    for Name in CACHE_INDICATORS:
        if Name in response.headers:
            return Name
    return ""


def CacheHit(response, indicator: str) -> bool:
    if not indicator:
        return False
    Value = (response.headers.get(indicator, "") or "").strip().lower()
    if indicator == "age":
        return Value not in ("", "0")
    return any(Token in Value for Token in HIT_TOKENS)
