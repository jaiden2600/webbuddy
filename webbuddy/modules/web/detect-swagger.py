import json
import re
import secrets
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import yaml

from webbuddy.sdk import Asset, Context, Finding, Module, http, wordlist

WORDLIST_URL = "https://raw.githubusercontent.com/coffinxp/swagger/refs/heads/main/swagger-wordlist.txt"
WORDLIST_NAME = "swagger-coffinxp.txt"

STATIC_PATHS = [
    "/swagger.json", "/swagger.yaml", "/swagger.yml",
    "/v1/swagger.json", "/v2/swagger.json", "/v3/swagger.json",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/api-docs.json", "/api-docs/swagger.json",
    "/openapi.json", "/openapi.yaml", "/openapi.yml",
    "/api/openapi.json", "/api/swagger.json",
    "/swagger/v1/swagger.json", "/swagger-ui.html", "/swagger-ui/",
    "/swagger/index.html", "/redoc", "/docs", "/api/docs",
]

UI_MARKERS = ("swagger-ui", "swaggerui", "swaggeruibundle", "redoc", "rapidoc")
ROBOTS_KEYWORDS = ("swagger", "api-doc", "apidoc", "openapi", "redoc", "/api", "docs")
YAML_SPEC_REGEX = re.compile(r"\s*(?:#.*\n\s*)*[\"']?(?:swagger|openapi)[\"']?\s*:")
MAX_CANDIDATES = 300
MAX_SPEC_HITS = 3
MAX_ENDPOINT_ASSETS_PER_SPEC = 500


@Module(dependencies=["http-probe"],
        description="Discovers exposed Swagger/OpenAPI specs and extracts every documented route")
def DetectSwagger(target: str, context: Context) -> list:
    Base = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    Candidates = CandidateUrls(Base, context.rate)
    Responses = []
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 30))) as Pool:
        Futures = {Pool.submit(http.Get, Url, timeout=10, rate=context.rate): Url for Url in Candidates}
        for Future, Url in Futures.items():
            try:
                Response = Future.result()
            except Exception:
                continue
            if Response.status and Response.status < 400:
                Responses.append((Url, Response))

    # Catch-all pages carrying UI markers everywhere aren't a UI
    Control = http.Get(f"{Base}/webbuddy-{secrets.token_hex(6)}", timeout=10, rate=context.rate)
    IsUiEverywhere = bool(Control.status) and Control.status < 400 and HasUiMarker(Control.text)

    Results = []
    SpecHits = 0
    SeenSpecs = set()
    UiHit = None
    for Url, Response in Responses:
        Spec = AsSpec(Response.text)
        if Spec is not None:
            # Same document served under several paths
            if SpecHits >= MAX_SPEC_HITS or Response.text in SeenSpecs:
                continue
            SeenSpecs.add(Response.text)
            SpecHits += 1
            Endpoints = ExpandPaths(Spec, Url)
            Results.append(Finding(
                "Exposed Swagger/OpenAPI specification", Url, severity="medium",
                module="detect-swagger",
                evidence=f"{len(Endpoints)} documented endpoint(s) extracted from {Url}"))
            for Endpoint in Endpoints[:MAX_ENDPOINT_ASSETS_PER_SPEC]:
                Results.append(Asset(Endpoint, "api_endpoint", source=target, module="detect-swagger"))
        elif UiHit is None and not IsUiEverywhere and HasUiMarker(Response.text):
            UiHit = Url

    if SpecHits == 0 and UiHit:
        Results.append(Finding("Swagger/OpenAPI UI exposed", UiHit, severity="low",
                               module="detect-swagger",
                               evidence="Swagger UI / Redoc / RapiDoc reachable without auth"))
    return Results


def HasUiMarker(text: str) -> bool:
    Lowered = (text or "").lower()
    return any(Marker in Lowered for Marker in UI_MARKERS)


def CandidateUrls(base: str, rate: float) -> list[str]:
    # Ordered so the cap keeps static paths and robots hints
    Paths = list(STATIC_PATHS) + RobotsHints(base, rate)
    WordlistPath = wordlist.Fetch(WORDLIST_URL, WORDLIST_NAME)
    if WordlistPath:
        try:
            with open(WordlistPath, errors="ignore") as File:
                for Line in File:
                    Path = Line.strip()
                    if Path:
                        Paths.append("/" + Path.lstrip("/"))
        except OSError:
            pass

    return [base + Path for Path in list(dict.fromkeys(Paths))[:MAX_CANDIDATES]]


def RobotsHints(base: str, rate: float) -> list[str]:
    # Doc-looking robots paths often point at a hidden spec
    Response = http.Get(f"{base}/robots.txt", timeout=8, rate=rate)
    if not Response.status or Response.status >= 400:
        return []
    Hints = []
    for Line in (Response.text or "").splitlines():
        Found = re.match(r"(?i)\s*(dis)?allow\s*:\s*(\S+)", Line)
        if not Found:
            continue
        Path = Found.group(2)
        if any(Keyword in Path.lower() for Keyword in ROBOTS_KEYWORDS):
            Hints.append(Path if Path.startswith("/") else "/" + Path)
    return Hints


def AsSpec(text: str) -> dict | None:
    if not text or len(text) > 5_000_000:
        return None
    try:
        Spec = json.loads(text)
    except ValueError:
        # /swagger.yaml and /openapi.yml candidates
        if not YAML_SPEC_REGEX.match(text):
            return None
        try:
            Spec = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
    if not isinstance(Spec, dict):
        return None
    if "swagger" in Spec or "openapi" in Spec or isinstance(Spec.get("paths"), dict):
        return Spec
    return None


def ExpandPaths(spec: dict, url: str) -> list[str]:
    Paths = spec.get("paths")
    if not isinstance(Paths, dict):
        return []

    BaseUrl = SpecBaseUrl(spec, url)
    return [urllib.parse.urljoin(BaseUrl + "/", RoutePath.lstrip("/"))
            for RoutePath in Paths if isinstance(RoutePath, str)]


def SpecBaseUrl(spec: dict, url: str) -> str:
    Parsed = urllib.parse.urlparse(url)
    Root = f"{Parsed.scheme}://{Parsed.netloc}"

    # OpenAPI 3.x servers[0].url
    Servers = spec.get("servers")
    if isinstance(Servers, list) and Servers and isinstance(Servers[0], dict):
        ServerUrl = Servers[0].get("url")
        if isinstance(ServerUrl, str) and ServerUrl.startswith("http"):
            return ServerUrl.rstrip("/")
        if isinstance(ServerUrl, str) and ServerUrl.strip("/"):
            return Root + "/" + ServerUrl.strip("/")

    # Swagger 2.0 host + basePath + schemes
    Host = spec.get("host")
    BasePath = spec.get("basePath")
    if isinstance(Host, str) and Host or isinstance(BasePath, str) and BasePath:
        Schemes = spec.get("schemes")
        Scheme = Schemes[0] if isinstance(Schemes, list) and Schemes else Parsed.scheme
        Host = Host if isinstance(Host, str) and Host else Parsed.netloc
        Base = BasePath.strip("/") if isinstance(BasePath, str) else ""
        return f"{Scheme}://{Host}" + (f"/{Base}" if Base else "")

    return Root
