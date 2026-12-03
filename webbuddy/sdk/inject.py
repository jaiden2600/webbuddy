# A Position is one injectable spot (query, body field, header) plus a
# rebuild closure: value -> (method, url, body, headers)

import json
import urllib.parse

INJECTABLE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For")


class Position:
    def __init__(self, label: str, value: str, rebuild):
        self.label = label
        self.value = value
        self.rebuild = rebuild

    def Send(self, http, value: str, timeout: float = 8, rate: float = 0.0, redirects: bool = True,
             headers: dict | None = None):
        Method, Url, Body, Headers = self.rebuild(value)
        if headers:
            Headers = {**(Headers or {}), **headers}
        return http.Request(Method, Url, data=Body, headers=Headers, timeout=timeout,
                            rate=rate, redirects=redirects)

    # (method, url) of the unmutated request
    def Base(self) -> tuple[str, str]:
        Method, Url, Body, Headers = self.rebuild(self.value)
        return Method, Url


# --request positions when given, else query params of urls
def PositionsFor(context, urls: list[str]) -> list[Position]:
    if getattr(context, "request", None):
        return RequestPositions(context.request)
    Positions = []
    for Url in urls:
        Positions += UrlPositions(Url)
    return Positions


def UrlPositions(url: str) -> list[Position]:
    Parsed = urllib.parse.urlparse(url)
    Query = urllib.parse.parse_qs(Parsed.query, keep_blank_values=True)
    return [QueryPosition("GET", Parsed, Query, Name, None, None) for Name in Query]


def RequestPositions(request) -> list[Position]:
    Parsed = urllib.parse.urlparse(request.url)
    Query = urllib.parse.parse_qs(Parsed.query, keep_blank_values=True)
    ContentType = request.ContentType().lower()

    Positions = [QueryPosition(request.method, Parsed, Query, Name, request.body, request.headers)
                 for Name in Query]

    if "application/json" in ContentType:
        Positions += JsonPositions(request)
    elif "multipart/form-data" not in ContentType and ("x-www-form-urlencoded" in ContentType or request.body):
        Positions += FormPositions(request)

    for Header in INJECTABLE_HEADERS:
        Positions.append(HeaderPosition(request, Header))
    return Positions


def QueryPosition(method: str, parsed, query: dict, name: str, body, headers) -> Position:
    Base = (query.get(name) or [""])[0]

    def Rebuild(value):
        Mutated = {Key: Values[:] for Key, Values in query.items()}
        Mutated[name] = [value]
        NewUrl = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(Mutated, doseq=True)))
        return method, NewUrl, body, headers

    return Position(f"query {name!r}", Base, Rebuild)


def JsonPositions(request) -> list[Position]:
    try:
        Data = json.loads(request.body)
    except Exception:
        return []
    if not isinstance(Data, dict):
        return []

    Positions = []
    for Name, Value in Data.items():
        if isinstance(Value, (dict, list)):
            continue
        Base = "" if Value is None else str(Value)

        def Rebuild(value, name=Name):
            Mutated = dict(Data)
            Mutated[name] = value
            return request.method, request.url, json.dumps(Mutated), request.headers

        Positions.append(Position(f"json field {Name!r}", Base, Rebuild))
    return Positions


def FormPositions(request) -> list[Position]:
    Form = urllib.parse.parse_qs(request.body, keep_blank_values=True)
    Positions = []
    for Name in Form:
        Base = (Form.get(Name) or [""])[0]

        def Rebuild(value, name=Name):
            Mutated = {Key: Values[:] for Key, Values in Form.items()}
            Mutated[name] = [value]
            return request.method, request.url, urllib.parse.urlencode(Mutated, doseq=True), request.headers

        Positions.append(Position(f"form field {Name!r}", Base, Rebuild))
    return Positions


def HeaderPosition(request, name: str) -> Position:
    Base = ""
    for Key, Value in request.headers.items():
        if Key.lower() == name.lower():
            Base = Value
            break

    def Rebuild(value):
        Headers = {Key: Existing for Key, Existing in request.headers.items() if Key.lower() != name.lower()}
        Headers[name] = value
        return request.method, request.url, request.body, Headers

    return Position(f"header {name!r}", Base, Rebuild)
