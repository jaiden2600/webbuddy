import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}
ROOTS = ("Query", "QueryRoot", "query_root", "Root")
MAX_ENDPOINTS = 5


@Module(dependencies=["detect-graphql"],
        description="Audits known GraphQL endpoints for introspection, DoS, CSRF and info leaks")
def GraphqlAudit(target, context):
    Findings = []
    Workers = min(context.concurrency, 30)
    for Endpoint in Endpoints(context, target)[:MAX_ENDPOINTS]:
        for Title, Severity, Detail in RunTests(Endpoint, context.rate, Workers):
            Findings.append(Finding(f"GraphQL: {Title}", Endpoint, severity=Severity,
                                    module="graphql-audit", evidence=Detail))
    return Findings


def Endpoints(context, target):
    # Confirmed endpoints, plus a direct GraphQL target
    Found = list(context.Assets(kind="graphql_endpoint", source=target))
    if target.startswith("http"):
        Direct = target.split("?")[0]
        if Direct not in Found and IsGraphql(Direct, context.rate):
            Found.append(Direct)
    Seen: set = set()
    return [Link for Link in Found if not (Link in Seen or Seen.add(Link))]


def IsGraphql(url, rate):
    Response, Parsed = Gql(url, "query cop { __typename }", rate)
    if not isinstance(Parsed, dict):
        return False
    Data = Parsed.get("data")
    if isinstance(Data, dict) and Data.get("__typename") in ROOTS:
        return True
    return bool(Parsed.get("errors")) or Data is not None


def RunTests(url, rate, workers):
    Tests = (Introspection, Graphiql, GetMethod, GetMutation, PostCsrf,
             Batching, AliasOverload, DirectiveOverload, CircularIntrospection,
             FieldSuggestions, TraceMode, UnhandledError)
    Results = []
    with ThreadPoolExecutor(max_workers=min(workers, len(Tests))) as Pool:
        Futures = {Pool.submit(SafeTest, Test, url, rate): Test for Test in Tests}
        for Future in as_completed(Futures):
            try:
                Hit = Future.result()
            except Exception:
                Hit = None
            if Hit:
                Results.append(Hit)
    return Results


def SafeTest(test, url, rate):
    try:
        return test(url, rate)
    except Exception:
        return None


def Introspection(url, rate):
    Response, Parsed = Gql(url, "query cop { __schema { types { name fields { name } } } }", rate)
    if Dig(Parsed, "data", "__schema", "types"):
        return ("Introspection enabled", "high", "Full schema retrievable via introspection")
    return None


def Graphiql(url, rate):
    Response = http.Get(url, headers={"Accept": "text/html"}, timeout=8, rate=rate)
    Marks = ("graphiql.min.css", "GraphQL Playground", "GraphiQL", "graphql-playground")
    if Response.status and any(Marker in Response.text for Marker in Marks):
        return ("GraphQL IDE exposed", "low", "GraphiQL / Playground reachable")
    return None


def GetMethod(url, rate):
    Response = http.Get(url, parameters={"query": "query cop {__typename}"}, headers=HEADERS, timeout=8, rate=rate)
    if Dig(Json(Response), "data", "__typename"):
        return ("Queries allowed over GET", "medium", "GET-based queries enable CSRF")
    return None


def GetMutation(url, rate):
    Response = http.Get(url, parameters={"query": "mutation cop {__typename}"}, headers=HEADERS, timeout=8, rate=rate)
    if Dig(Json(Response), "data", "__typename"):
        return ("Mutation allowed over GET", "medium", "GET-based mutation enables CSRF")
    return None


def PostCsrf(url, rate):
    Response = http.Post(url, data={"query": "query cop { __typename }"}, timeout=8, rate=rate)
    if Dig(Json(Response), "data", "__typename"):
        return ("POST url-encoded query accepted", "medium", "Non-JSON POST enables CSRF")
    return None


def Batching(url, rate):
    Response, Parsed = Gql(url, "query cop { __typename }", rate, batch=True)
    if isinstance(Parsed, list) and len(Parsed) >= 10:
        return ("Array-based query batching", "high", "10+ batched queries accepted (DoS)")
    return None


def AliasOverload(url, rate):
    Aliases = "".join(f"alias{Index}:__typename\n" for Index in range(101))
    Response, Parsed = Gql(url, "query cop { " + Aliases + " }", rate)
    if Dig(Parsed, "data", "alias100"):
        return ("Alias overloading", "high", "100+ aliases accepted (DoS)")
    return None


def DirectiveOverload(url, rate):
    Response, Parsed = Gql(url, "query cop { __typename " + "@aa" * 10 + " }", rate)
    Errs = Parsed.get("errors") if isinstance(Parsed, dict) else None
    if isinstance(Errs, list) and len(Errs) == 10:
        return ("Directive overloading", "high", "Duplicated directives accepted (DoS)")
    return None


def CircularIntrospection(url, rate):
    Query = ("query cop { __schema { types { fields { type { fields { type { fields "
         "{ type { fields { type { name } } } } } } } } } } }")
    Response, Parsed = Gql(url, Query, rate)
    Types = Dig(Parsed, "data", "__schema", "types")
    if isinstance(Types, list) and len(Types) > 25:
        return ("Circular introspection query", "high", "Deeply nested introspection allowed (DoS)")
    return None


def FieldSuggestions(url, rate):
    Response, Parsed = Gql(url, "query cop { __schema { directive } }", rate)
    if isinstance(Parsed, dict):
        for Error in (Parsed.get("errors") or []):
            if "Did you mean" in str(Error.get("message", "")):
                return ("Field suggestions enabled", "low", "Error messages suggest field names")
    return None


def TraceMode(url, rate):
    Response, Parsed = Gql(url, "query cop { __typename }", rate)
    if isinstance(Parsed, dict) and "'tracing'" in str(Parsed).lower().replace('"', "'"):
        return ("Tracing enabled", "info", "Response exposes tracing/timing extensions")
    return None


def UnhandledError(url, rate):
    Response, Parsed = Gql(url, "qwerty cop { abc }", rate)
    if isinstance(Parsed, dict) and "'exception'" in str(Parsed).lower().replace('"', "'"):
        return ("Unhandled errors", "info", "Exception details leaked in error response")
    return None


def Gql(url, query, rate, operation="query", batch=False):
    if batch:
        Body = json.dumps([{operation: query} for Copy in range(10)])
    else:
        Body = json.dumps({operation: query, "operationName": "cop"})
    Response = http.Post(url, data=Body, headers=HEADERS, timeout=8, rate=rate)
    return Response, ParseJson(Response.text)


def Json(response):
    return ParseJson(response.text)


def ParseJson(text):
    try:
        return json.loads(text)
    except Exception:
        return None


def Dig(data, *keys):
    Current = data
    for Key in keys:
        if not isinstance(Current, dict):
            return None
        Current = Current.get(Key)
    return Current
