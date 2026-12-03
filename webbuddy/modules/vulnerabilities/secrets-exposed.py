import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Finding, Module, http

# Generic KEY: value / KEY=value credential in YAML/env-style files
KV_SECRET_RE = re.compile(
    r"(?im)(PASSWORD|SECRET|API[_-]?KEY|TOKEN|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AWS_)\w*\s*[:=]\s*[\"']?[\w./+-]{6,}")
# Literal value instead of a secrets reference
GHA_SECRET_RE = re.compile(
    r"(?im)(PASSWORD|SECRET|API[_-]?KEY|TOKEN|ACCESS[_-]?KEY)\s*:\s*[\"']?[\w./+-]{6,}(?!\s*\}\})")
# Terraform state: plaintext credential attribute in the JSON dump
JSON_SECRET_RE = re.compile(r'(?i)"(password|secret|access_key|private_key|api_key|token)"\s*:\s*"[^"]{4,}"')

GHA_NAMES = ["ci", "build", "deploy", "release", "main", "test", "docker", "publish", "pipeline"]
GIT_PATHS = ["/.git/HEAD", "/.git/config", "/.git/index", "/.git/logs/HEAD", "/.git/COMMIT_EDITMSG"]
K8S_PROBES = [
    (10255, "/pods",              "PodList"),
    (10255, "/spec/",             None),
    (10255, "/metrics",           None),
    (8080,  "/api/v1/pods",       "PodList"),
    (8080,  "/api/v1/namespaces", "NamespaceList"),
    (8080,  "/api",               "APIVersions"),
]


@Module(dependencies=["http-probe"],
        description="Probes the host for exposed secrets: CI/CD, Docker/.env, GitHub Actions, Terraform, .git, and unauthenticated Kubernetes ports")
def SecretsExposed(target, context):
    Base = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0]

    Findings = []
    Findings += ScanFiles(Base, context)
    Findings += ScanGit(Base, context, target)
    Findings += ScanKubernetes(Host, context)
    return Findings


def MarkerCheck(markers, requireAll=False, secretRe=None,
                secretSeverity="critical", plainSeverity="medium", plainEvidence=""):
    # Markers present (any, or all) -> confirmed; a hardcoded secret escalates
    def Check(text):
        Ok = all(Marker in text for Marker in markers) if requireAll else any(Marker in text for Marker in markers)
        if not Ok:
            return None
        if secretRe:
            Found = secretRe.findall(text)
            if Found:
                return (secretSeverity, f"Hardcoded credential-like value(s) found (e.g. {Found[0]})")
        return (plainSeverity, plainEvidence)
    return Check


def PrimarySecondaryCheck(primary, secondary, severity, evidence):
    def Check(text):
        if primary in text and any(Marker in text for Marker in secondary):
            return (severity, evidence)
        return None
    return Check


def EnvironmentCheck(text):
    Secrets = KV_SECRET_RE.findall(text)
    if "=" not in text.split("\n", 1)[0] and not Secrets:
        return None
    if not re.search(r"(?m)^\s*[\w.]+\s*=", text):
        return None
    if Secrets:
        return ("critical", f"{len(Secrets)} credential-like key(s) found (e.g. {Secrets[0]})")
    return ("high", "Environment file exposed with no obviously-named secret keys")


def TfStateCheck(text):
    if '"terraform_version"' not in text and '"resources"' not in text:
        return None
    Secrets = JSON_SECRET_RE.findall(text)
    if Secrets:
        return ("critical", f"{len(Secrets)} plaintext credential attribute(s) found (e.g. {Secrets[0]})")
    return ("critical", "State file exposed - full resource attribute dump")


def TfSourceCheck(text):
    if not re.search(r'\b(resource|variable|provider|module)\s*"', text):
        return None
    return ("medium", "Discloses infrastructure layout, provider config, and variable names")


def FileProbes():
    # (path, label, check) for every host-root file we probe
    Probes = []

    Cicd = {
        "/.travis.yml":             ("language:", "script:", "before_install:"),
        "/.gitlab-ci.yml":          ("stages:", "script:", "image:"),
        "/Jenkinsfile":             ("pipeline {", "node {", "stage("),
        "/azure-pipelines.yml":     ("trigger:", "pool:", "steps:"),
        "/.circleci/config.yml":    ("version: 2", "jobs:", "workflows:"),
        "/bitbucket-pipelines.yml": ("pipelines:", "image:"),
        "/.drone.yml":              ("kind: pipeline", "steps:"),
        "/appveyor.yml":            ("build_script:", "environment:"),
    }
    for Path, Markers in Cicd.items():
        Probes.append((Path, f"CI/CD config: {Path.lstrip('/')}",
                       MarkerCheck(Markers, secretRe=KV_SECRET_RE, plainSeverity="medium",
                                   plainEvidence="Pipeline config exposed - discloses build/deploy steps and internal hostnames")))

    for Name in GHA_NAMES:
        for Extension in (".yml", ".yaml"):
            Path = f"/.github/workflows/{Name}{Extension}"
            Probes.append((Path, f"GitHub Actions workflow: {Name}{Extension}",
                           MarkerCheck(("on:", "jobs:"), requireAll=True, secretRe=GHA_SECRET_RE, plainSeverity="medium",
                                       plainEvidence="Workflow exposed - discloses build/deploy steps and runner configuration")))

    ComposeCheck = PrimarySecondaryCheck("services:", ("image:", "build:"), "high",
                                         "Discloses internal service/image/build topology")
    Probes.append(("/docker-compose.yml",  "docker-compose.yml",  ComposeCheck))
    Probes.append(("/docker-compose.yaml", "docker-compose.yaml", ComposeCheck))
    Probes.append(("/Dockerfile", "Dockerfile",
                   PrimarySecondaryCheck("FROM ", ("RUN ", "COPY ", "CMD "), "high",
                                         "Discloses internal service/image/build topology")))
    Probes.append(("/.env", ".env file", EnvironmentCheck))

    for Path in ("/terraform.tfstate", "/.terraform/terraform.tfstate", "/terraform.tfstate.backup"):
        Probes.append((Path, "Terraform state file", TfStateCheck))
    for Path in ("/main.tf", "/variables.tf", "/outputs.tf", "/terraform.tfvars"):
        Probes.append((Path, f"Terraform source: {Path.lstrip('/')}", TfSourceCheck))

    return Probes


FILE_PROBES = FileProbes()


def ScanFiles(base, context):
    Findings = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 15)) as Pool:
        Futures = {Pool.submit(http.Get, base + Path, None, None, 10, context.rate): (Path, Label, Check)
                   for Path, Label, Check in FILE_PROBES}
        for Future in as_completed(Futures):
            Path, Label, Check = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if Response.status != 200 or not Response.text:
                continue
            Result = Check(Response.text)
            if Result:
                Severity, Evidence = Result
                Findings.append(Finding(f"Exposed {Label}", base + Path, severity=Severity,
                                        module="secrets-exposed", evidence=Evidence))
    return Findings


def ScanGit(base, context, target):
    Hits = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 10)) as Pool:
        Futures = {Pool.submit(http.Get, base + GitPath, None, None, 10, context.rate): GitPath for GitPath in GIT_PATHS}
        for Future in as_completed(Futures):
            Path = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if Response.status == 200 and GitConfirms(Path, Response.text):
                Hits.append(Path)

    # COMMIT_EDITMSG only corroborates; catch-all pages match it
    if not any(Path != "/.git/COMMIT_EDITMSG" for Path in Hits):
        return []
    return [
        Finding("Exposed .git directory", base + "/.git/", severity="critical",
                module="secrets-exposed",
                evidence=f"Confirmed via {', '.join(sorted(Hits))} - full commit history "
                         f"(including deleted/renamed files) is downloadable"),
        Asset(base, "git_exposure", source=target, module="secrets-exposed"),
    ]


def GitConfirms(path, text):
    if not text:
        return False
    Stripped = text.strip()
    if path.endswith("HEAD") and path != "/.git/COMMIT_EDITMSG":
        return Stripped.startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}", Stripped))
    if path.endswith("config"):
        return "[core]" in text
    if path.endswith("index"):
        return text[:4] == "DIRC"
    if path.endswith("COMMIT_EDITMSG"):
        return bool(Stripped) and len(Stripped) < 2000 and "<" not in Stripped[:200]
    return False


def ScanKubernetes(host, context):
    Findings = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 10)) as Pool:
        Futures = {Pool.submit(http.Get, f"http://{host}:{Port}{Path}", None, None, 6, context.rate): (Port, Path, Kind)
                   for Port, Path, Kind in K8S_PROBES}
        for Future in as_completed(Futures):
            Port, Path, Kind = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if Response.status != 200 or not Response.text:
                continue
            Hit = K8sConfirm(Path, Kind, Response.text)
            if Hit:
                Url = f"http://{host}:{Port}{Path}"
                Findings.append(Finding(f"Exposed Kubernetes endpoint: {Url}", Url, severity="critical",
                                        module="secrets-exposed", evidence=Hit))
    return Findings


def K8sConfirm(path, kind, text):
    if kind:
        try:
            Data = json.loads(text)
        except Exception:
            return None
        if isinstance(Data, dict) and Data.get("kind") == kind:
            Count = len(Data.get("items", [])) if "items" in Data else 0
            return f"Unauthenticated {kind} response" + (f" ({Count} item(s))" if Count else "")
        return None
    if path == "/metrics" and "kubelet_" in text:
        return "Unauthenticated kubelet /metrics exposed (no auth token required)"
    if path == "/spec/" and any(Marker in text for Marker in ('"num_cores"', '"machine_id"', '"memory_capacity"')):
        return "Unauthenticated kubelet node spec exposed (hardware/machine info)"
    return None
