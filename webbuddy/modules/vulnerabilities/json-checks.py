import json
import random
import string

from webbuddy.sdk import Finding, Module, http

GUESSED_FIELDS = ["id", "username", "password", "role", "isAdmin", "token", "email"]
JUGGLE_VALUES = [True, False, 0, 1, [], {}, None]
SUCCESS_STATUSES = {200, 201, 202}
FAIL_STATUSES = {400, 401, 403}


@Module(dependencies=["passive-url-extract"],
        description="Tests JSON bodies for type-juggling bypasses, duplicate-key parsing discrepancies, and content-type confusion")
def JsonHacking(target, context):
    if context.request and "application/json" in context.request.ContentType().lower():
        return CheckRequest(context.request, context.rate)
    return CheckGuessed(target, context)


def CheckRequest(request, rate):
    try:
        Baseline = json.loads(request.body)
    except Exception:
        return []
    if not isinstance(Baseline, dict):
        return []

    BaselineResponse = http.Request(request.method, request.url, data=request.body, headers=request.headers, timeout=10, rate=rate)
    if not BaselineResponse.status:
        return []

    Findings = []
    Findings += CheckTypeJuggling(request, Baseline, BaselineResponse, rate)
    Findings += CheckDuplicateKeys(request, Baseline, rate)
    Findings += CheckContentTypeConfusion(request, rate)
    return Findings


def CheckTypeJuggling(request, baseline, baselineResponse, rate):
    Findings = []
    StringFields = [Key for Key, FieldValue in baseline.items() if isinstance(FieldValue, str)]
    for Field in StringFields:
        for Value in JUGGLE_VALUES:
            Mutated = dict(baseline)
            Mutated[Field] = Value
            Response = http.Request(request.method, request.url, data=json.dumps(Mutated), headers=request.headers,
                                timeout=10, rate=rate)
            if not Response.status:
                continue
            if baselineResponse.status in FAIL_STATUSES and Response.status in SUCCESS_STATUSES:
                Findings.append(Finding(f"JSON type-juggling bypass: {Field}", request.url, severity="high",
                                        module="json-checks",
                                        evidence=f"Replacing {Field!r} (a string) with {Value!r} turned an "
                                                 f"HTTP {baselineResponse.status} into HTTP {Response.status} -- "
                                                 f"likely a loose-comparison type-confusion bypass"))
                break
    return Findings


def CheckDuplicateKeys(request, baseline, rate):
    Findings = []
    for Field, FirstValue in baseline.items():
        if not isinstance(FirstValue, str):
            continue
        Marker = "ps" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))

        FirstResponse = http.Request(request.method, request.url, data=json.dumps({**baseline, Field: FirstValue}),
                                 headers=request.headers, timeout=10, rate=rate)
        LastResponse = http.Request(request.method, request.url, data=json.dumps({**baseline, Field: Marker}),
                                headers=request.headers, timeout=10, rate=rate)
        DuplicatedBody = DuplicateKeyJson(baseline, Field, FirstValue, Marker)
        DuplicateResponse = http.Request(request.method, request.url, data=DuplicatedBody, headers=request.headers, timeout=10, rate=rate)

        if not (FirstResponse.status and LastResponse.status and DuplicateResponse.status):
            continue
        if (len(DuplicateResponse.text or "") == len(LastResponse.text or "")
                and len(DuplicateResponse.text or "") != len(FirstResponse.text or "")):
            Findings.append(Finding(f"Duplicate JSON key parsed as last-value: {Field}", request.url,
                                    severity="low", module="json-checks",
                                    evidence=f"Sending {{\"{Field}\": {FirstValue!r}, \"{Field}\": {Marker!r}}} "
                                             f"produced the same response as sending only the LAST value -- "
                                             f"if any validation layer reads the first occurrence instead, "
                                             f"this is a bypass vector"))
    return Findings


def DuplicateKeyJson(baseline, field, firstValue, lastValue):
    # json.dumps can't emit duplicate keys, so build the raw text by hand
    Rest = {Key: FieldValue for Key, FieldValue in baseline.items() if Key != field}
    RestJson = json.dumps(Rest)
    FirstPair = json.dumps({field: firstValue})[1:-1]
    LastPair = json.dumps({field: lastValue})[1:-1]
    if RestJson == "{}":
        return "{" + FirstPair + ", " + LastPair + "}"
    return RestJson[:-1] + ", " + FirstPair + ", " + LastPair + "}"


def CheckContentTypeConfusion(request, rate):
    Findings = []
    for FakeType in ("application/xml", "text/xml", "application/x-www-form-urlencoded"):
        Headers = {**request.headers, "Content-Type": FakeType}
        Response = http.Request(request.method, request.url, data=request.body, headers=Headers, timeout=10, rate=rate)
        if Response.status and Response.status < 400:
            Findings.append(Finding(f"Server accepts JSON body with Content-Type: {FakeType}", request.url,
                                    severity="low", module="json-checks",
                                    evidence=f"Sent the same JSON body with a mismatched {FakeType} "
                                             f"Content-Type and got HTTP {Response.status} -- the server isn't "
                                             f"enforcing declared content type, widening which parser (and "
                                             f"which payload classes, e.g. XXE) can actually reach this body"))
            break
    return Findings


def CheckGuessed(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Baseline = {GuessedField: "test" for GuessedField in GUESSED_FIELDS}
    BaselineResponse = http.Post(Url, json.dumps(Baseline), None, {"Content-Type": "application/json"},
                             timeout=10, rate=context.rate)
    if not BaselineResponse.status:
        return []

    Findings = []
    for Field in GUESSED_FIELDS:
        for Value in (True, 0, []):
            Mutated = dict(Baseline)
            Mutated[Field] = Value
            Response = http.Post(Url, json.dumps(Mutated), None, {"Content-Type": "application/json"},
                             timeout=10, rate=context.rate)
            if (Response.status and BaselineResponse.status in FAIL_STATUSES
                    and Response.status in SUCCESS_STATUSES):
                Findings.append(Finding(f"JSON type-juggling bypass: {Field}", Url, severity="high",
                                        module="json-checks",
                                        evidence=f"Guessed field {Field!r} replaced with {Value!r} turned "
                                                 f"HTTP {BaselineResponse.status} into HTTP {Response.status}"))
                break
    return Findings
