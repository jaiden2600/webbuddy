import json
import secrets
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Context, Module, http, wordlist

PATHS = ["/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/v2/graphql",
         "/query", "/gql", "/api/gql", "/graphql/console", "/graphql-api"]
WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/graphql.txt"
WORDLIST_NAME = "graphql-seclists.txt"
HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}
PROBE_BODY = json.dumps({"query": "query cop { __typename }", "operationName": "cop"})
MAX_ENDPOINTS = 5


@Module(dependencies=["http-probe"],
        description="Discovers GraphQL endpoints on live hosts (path list + wordlist, confirmed via introspection)")
def DetectGraphql(target: str, context: Context) -> list:
    Endpoints = FindEndpoints(context, target)[:MAX_ENDPOINTS]
    return [Asset(Endpoint, "graphql_endpoint", source=target, module="detect-graphql")
            for Endpoint in Endpoints]


def FindEndpoints(context: Context, host: str) -> list[str]:
    Candidates = []
    for Url in context.Assets(kind="url", source=host) + context.Assets(kind="api_endpoint", source=host):
        if "graphql" in Url.lower() or "/gql" in Url.lower():
            Candidates.append(Url.split("?")[0])
    Base = (host if host.startswith("http") else f"https://{host}").rstrip("/")
    for Path in PATHS + WordlistPaths():
        Candidates.append(Base + Path)

    Unique = list(dict.fromkeys(Candidates))
    if not Unique:
        return []

    # A nonsense path sets the bar; catch-all JSON APIs answer it too
    Control = Strength(f"{Base}/webbuddy-{secrets.token_hex(6)}", context.rate)
    Confirmed = []
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 30))) as Pool:
        Futures = {Pool.submit(Strength, Url, context.rate): Url for Url in Unique}
        for Future in as_completed(Futures):
            try:
                if Future.result() > Control:
                    Confirmed.append(Futures[Future])
            except Exception:
                continue
    return sorted(Confirmed)


def WordlistPaths() -> list[str]:
    Path = wordlist.Fetch(WORDLIST_URL, WORDLIST_NAME)
    if not Path:
        return []
    try:
        with open(Path, errors="ignore") as File:
            return ["/" + Line.strip().lstrip("/") for Line in File if Line.strip()]
    except OSError:
        return []


# 2 = answered the query, 1 = GraphQL-shaped errors, 0 = not GraphQL
def Strength(url: str, rate: float) -> int:
    Response = http.Post(url, data=PROBE_BODY, headers=HEADERS, timeout=8, rate=rate)
    try:
        Body = json.loads(Response.text or "")
    except ValueError:
        return 0
    if not isinstance(Body, dict):
        return 0
    Data = Body.get("data")
    if isinstance(Data, dict) and "__typename" in Data:
        return 2
    Errors = Body.get("errors")
    if (isinstance(Errors, list) and Errors
            and all(isinstance(Error, dict) and "message" in Error for Error in Errors)):
        return 1
    return 0
