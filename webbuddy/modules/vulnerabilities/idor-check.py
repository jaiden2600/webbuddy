# Length divergence is a lead, not proof; severity reflects that

import json
import re
import urllib.parse

from webbuddy.sdk import Finding, Module, http

NUMERIC_RE = re.compile(r"^-?\d+$")
PATH_NUMERIC_RE = re.compile(r"^(-?\d+)(\.\w+)?$")
MULTIPART_NAME_RE = re.compile(r'name="([^"]+)"')


@Module(dependencies=["parameter-discovery"],
        description="Finds numeric IDs in the path/query/body and probes horizontal IDOR by incrementing them")
def IdorCheck(target, context):
    if context.request:
        return CheckRawRequest(context.request, context.rate)
    return CheckUrl(target, context)


def CheckRawRequest(request, rate):
    Parsed = urllib.parse.urlparse(request.url)
    PathCandidates = NumericPathSegments(Parsed.path)
    QueryCandidates = NumericQueryParameters(Parsed.query)
    ContentType = request.ContentType().lower()
    Boundary = None
    if "application/json" in ContentType:
        BodyCandidates = NumericJsonFields(request.body)
    elif "multipart/form-data" in ContentType:
        Boundary = MultipartBoundary(ContentType)
        BodyCandidates = NumericMultipartFields(request.body, Boundary) if Boundary else []
    elif "application/x-www-form-urlencoded" in ContentType or (request.body and not ContentType):
        BodyCandidates = NumericQueryParameters(request.body)
    else:
        BodyCandidates = []

    if not (PathCandidates or QueryCandidates or BodyCandidates):
        return []

    Baseline = http.Request(request.method, request.url, data=request.body or None, headers=request.headers, timeout=10, rate=rate)
    if not Baseline.status:
        return []

    Findings = []
    for Index, Value in PathCandidates:
        NewPath = UpdatePathSegment(Parsed.path, Index, int(re.search(r"-?\d+", Value).group()) + 1)
        NewUrl = urllib.parse.urlunparse(Parsed._replace(path=NewPath))
        Findings += Try(request.method, NewUrl, request.body, request.headers, Baseline, rate,
                         f"path segment {Index} ({Value} -> +1)")

    for Key, Value in QueryCandidates:
        NewQuery = UpdateQueryParameter(Parsed.query, Key, int(Value) + 1)
        NewUrl = urllib.parse.urlunparse(Parsed._replace(query=NewQuery))
        Findings += Try(request.method, NewUrl, request.body, request.headers, Baseline, rate,
                         f"query parameter {Key!r} ({Value} -> {int(Value) + 1})")

    for Key, Value in BodyCandidates:
        if "application/json" in ContentType:
            NewBody = UpdateJsonField(request.body, Key, int(Value) + 1)
        elif Boundary:
            NewBody = UpdateMultipartField(request.body, Boundary, Key, int(Value) + 1)
        else:
            NewBody = UpdateQueryParameter(request.body, Key, int(Value) + 1)
        Findings += Try(request.method, request.url, NewBody, request.headers, Baseline, rate,
                         f"body field {Key!r} ({Value} -> {int(Value) + 1})")

    return Findings


def Try(method, url, body, headers, baseline, rate, description):
    Response = http.Request(method, url, data=body or None, headers=headers, timeout=10, rate=rate)
    if not Response.status:
        return []
    if Response.status == 200 and len(Response.text or "") != len(baseline.text or ""):
        return [Finding(f"Potential IDOR: {description}", url, severity="medium", module="idor-check",
                        evidence=f"Mutated {description} returned HTTP 200 with a different response "
                                 f"length than baseline ({len(baseline.text or '')} -> {len(Response.text or '')} "
                                 f"bytes) -- verify this isn't just the requester's own record before reporting")]
    return []


def CheckUrl(target, context):
    Findings = []
    for Url in ParameterUrls(context, target)[:15]:
        Parsed = urllib.parse.urlparse(Url)
        PathCandidates = NumericPathSegments(Parsed.path)
        QueryCandidates = NumericQueryParameters(Parsed.query)
        if not (PathCandidates or QueryCandidates):
            continue

        Baseline = http.Get(Url, timeout=10, rate=context.rate)
        if not Baseline.status:
            continue

        for Index, Value in PathCandidates:
            NewPath = UpdatePathSegment(Parsed.path, Index, int(re.search(r"-?\d+", Value).group()) + 1)
            NewUrl = urllib.parse.urlunparse(Parsed._replace(path=NewPath))
            Findings += TryGet(NewUrl, Baseline, context.rate, f"path segment {Index} ({Value} -> +1)")

        for Key, Value in QueryCandidates:
            NewQuery = UpdateQueryParameter(Parsed.query, Key, int(Value) + 1)
            NewUrl = urllib.parse.urlunparse(Parsed._replace(query=NewQuery))
            Findings += TryGet(NewUrl, Baseline, context.rate, f"query parameter {Key!r} ({Value} -> {int(Value) + 1})")
    return Findings


def TryGet(url, baseline, rate, description):
    Response = http.Get(url, timeout=10, rate=rate)
    if Response.status == 200 and len(Response.text or "") != len(baseline.text or ""):
        return [Finding(f"Potential IDOR: {description}", url, severity="medium", module="idor-check",
                        evidence=f"Mutated {description} returned HTTP 200 with a different response "
                                 f"length than baseline ({len(baseline.text or '')} -> {len(Response.text or '')} "
                                 f"bytes) -- verify this isn't just the requester's own record before reporting")]
    return []


def NumericPathSegments(path):
    Out = []
    for SegmentIndex, Segment in enumerate(path.split("/")):
        if Segment and PATH_NUMERIC_RE.match(Segment):
            Out.append((SegmentIndex, Segment))
    return Out


def NumericQueryParameters(query):
    Out = []
    for Key, Values in urllib.parse.parse_qs(query, keep_blank_values=True).items():
        for Value in Values:
            if NUMERIC_RE.match(Value):
                Out.append((Key, Value))
    return Out


def NumericJsonFields(body):
    try:
        Data = json.loads(body)
    except Exception:
        return []
    if not isinstance(Data, dict):
        return []
    return [(FieldName, FieldValue) for FieldName, FieldValue in Data.items() if isinstance(FieldValue, int) and not isinstance(FieldValue, bool)]


def MultipartBoundary(contentType):
    Match = re.search(r"boundary=([^;]+)", contentType)
    return Match.group(1).strip() if Match else None


def NumericMultipartFields(body, boundary):
    Out = []
    for Part in body.split("--" + boundary):
        Part = Part.strip()
        if not Part or Part == "--" or "\r\n\r\n" not in Part and "\n\n" not in Part:
            continue
        Header, Separator, Value = Part.partition("\n\n") if "\n\n" in Part else Part.partition("\r\n\r\n")
        NameMatch = MULTIPART_NAME_RE.search(Header)
        if NameMatch and NUMERIC_RE.match(Value.strip()):
            Out.append((NameMatch.group(1), Value.strip()))
    return Out


def UpdatePathSegment(path, index, newValue):
    Segments = path.split("/")
    Match = re.match(r"^-?\d+(\.\w+)?$", Segments[index])
    Segments[index] = f"{newValue}{Match.group(1) or ''}" if Match else str(newValue)
    return "/".join(Segments)


def UpdateQueryParameter(query, key, newValue):
    Parsed = urllib.parse.parse_qs(query, keep_blank_values=True)
    if key in Parsed:
        Parsed[key] = [str(newValue)] * len(Parsed[key])
    return urllib.parse.urlencode(Parsed, doseq=True)


def UpdateJsonField(body, key, newValue):
    try:
        Data = json.loads(body)
        Data[key] = newValue
        return json.dumps(Data)
    except Exception:
        return body


def UpdateMultipartField(body, boundary, key, newValue):
    Separator = "--" + boundary
    NewParts = []
    for Part in body.split(Separator):
        Stripped = Part.strip()
        SplitOn = "\r\n\r\n" if "\r\n\r\n" in Part else "\n\n"
        if Stripped and Stripped != "--" and SplitOn in Part:
            Header, Divider, Value = Part.partition(SplitOn)
            NameMatch = MULTIPART_NAME_RE.search(Header)
            if NameMatch and NameMatch.group(1) == key:
                Part = Header + SplitOn + str(newValue) + "\r\n"
        NewParts.append(Part)
    return Separator.join(NewParts)


# Query-parameter URLs plus URLs with a numeric path segment
def ParameterUrls(context, host):
    Seen, Out = set(), []
    Urls = context.Assets(kind="parameter", source=host) \
        + [Link for Link in context.Assets(kind="url", source=host) + context.Assets(kind="api_endpoint", source=host)
           if "?" in Link or NumericPathSegments(urllib.parse.urlparse(Link).path)]
    if host.startswith(("http://", "https://")):
        Urls.append(host)
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out
