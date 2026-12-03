import random
import string
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Context, Finding, Module, Option, http

MAX_URLS = 80
CANARY_NAME = "c4n4ry"


@Module(dependencies=["parameter-discovery"],
        description="Flags parameters whose value is reflected unencoded in the response (XSS candidates)",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                 Option("file", "File of URLs to test, one per line")])
def ReflectedParameters(target: str, context: Context) -> list:
    Probes = []
    for Url in ParameterUrls(context, target)[:MAX_URLS]:
        try:
            Parsed = urllib.parse.urlparse(Url)
        except ValueError:
            continue
        Parameters = urllib.parse.parse_qs(Parsed.query, keep_blank_values=True)
        for Name in Parameters:
            Probes.append((Url, Parsed, Parameters, Name))
    if not Probes:
        return []

    Results, Seen = [], set()
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 30))) as Pool:
        Futures = {Pool.submit(Reflects, Parsed, Parameters, Name, context.rate): (Url, Parsed, Name)
                   for Url, Parsed, Parameters, Name in Probes}
        for Future in as_completed(Futures):
            Url, Parsed, Name = Futures[Future]
            Key = (Parsed.netloc + Parsed.path, Name)
            if Key in Seen:
                continue
            try:
                IsHit = Future.result()
            except Exception:
                continue
            if IsHit:
                Seen.add(Key)
                Results.append(Finding(
                    f"Reflected parameter: {Name}", Url, severity="low",
                    module="reflected-parameters",
                    evidence=f"Value of '{Name}' reflected unencoded in the response body"))
                Results.append(Asset(Url, "reflected_param", source=target,
                                     module="reflected-parameters"))
    return Results


def Reflects(parsed: urllib.parse.ParseResult, parameters: dict, name: str, rate: float) -> bool:
    # Marker must reflect while an unrelated canary doesn't
    Marker = RandomToken()
    Canary = RandomToken()
    Mutated = {Key: Values[:] for Key, Values in parameters.items()}
    Mutated[name] = [Marker]
    Mutated[CANARY_NAME] = [Canary]
    Query = urllib.parse.urlencode(Mutated, doseq=True)
    Probe = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, Query, parsed.fragment))
    Response = http.Get(Probe, timeout=8, rate=rate)
    Body = Response.text or ""
    return bool(Response.status) and Marker in Body and Canary not in Body


def ParameterUrls(context: Context, host: str) -> list[str]:
    # A target carrying a query string is tested too
    Urls = context.Assets(kind="parameter", source=host) \
        + [Url for Url in context.Assets(kind="url", source=host) if "?" in Url]
    if "?" in host:
        Urls.append(host)
    return list(dict.fromkeys(Urls))


def RandomToken(length: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))
