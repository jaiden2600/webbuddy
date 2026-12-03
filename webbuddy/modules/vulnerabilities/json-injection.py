import json
import random
import string
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

MAX_URLS = 10
FIELDS = ["id", "name", "email", "data"]
HEADERS = {"Content-Type": "application/json"}


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Injects JSON string breakouts into request fields to catch naive re-serialization downstream")
def JsonInjection(target, context):
    Urls = TargetUrls(context, target)[:MAX_URLS]
    if not Urls:
        return []

    Findings = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 20)) as Pool:
        Futures = {Pool.submit(Probe, Url, Field, context.rate): (Url, Field)
                  for Url in Urls for Field in FIELDS}
        for Future in as_completed(Futures):
            Url, Field = Futures[Future]
            try:
                Hit = Future.result()
            except Exception:
                continue
            if Hit:
                Findings.append(Finding(f"JSON injection: {Field}", Url, severity=Hit[0],
                                        module="json-injection", evidence=Hit[1]))
    return Findings


def Probe(url, field, rate):
    Marker = "ps" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    InjectKey = "ps" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    InjectValue = "ps" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
    Breakout = f'{Marker}","{InjectKey}":"{InjectValue}'

    Base = http.Post(url, json.dumps({field: Marker}), None, HEADERS, 10, rate)
    Inj = http.Post(url, json.dumps({field: Breakout}), None, HEADERS, 10, rate)
    if not Inj.status:
        return None

    InjJson = TryParse(Inj.text)
    if InjJson is not None:
        Found = FindKey(InjJson, InjectKey)
        if Found == InjectValue:
            return ("critical",
                    f"Field {field!r}'s breakout value produced a genuine top-level/nested key "
                    f"{InjectKey!r}={InjectValue!r} in the parsed JSON response - the server re-embedded "
                    f"our string into a second JSON document without escaping it")
        return None

    BaseJson = TryParse(Base.text)
    if BaseJson is not None and Base.status == Inj.status:
        return ("high",
                f"Baseline request (field {field!r}=plain marker) returned valid JSON, but the same "
                f"request with a \",\"key\":\"value breakout in that field made the response "
                f"unparsable as JSON - the breakout corrupted server-side JSON structure")
    return None


def TryParse(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def FindKey(data, key):
    if isinstance(data, dict):
        if key in data:
            return data[key]
        for Nested in data.values():
            Found = FindKey(Nested, key)
            if Found is not None:
                return Found
    elif isinstance(data, list):
        for Item in data:
            Found = FindKey(Item, key)
            if Found is not None:
                return Found
    return None


def TargetUrls(context, host):
    Seen, Out = set(), []
    for Link in [host] + context.Assets(kind="url", source=host) + context.Assets(kind="api_endpoint", source=host):
        Base = Link.split("?")[0]
        if Base not in Seen:
            Seen.add(Base)
            Out.append(Base)
    return Out
