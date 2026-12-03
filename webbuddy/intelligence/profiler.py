import re
from datetime import datetime, timezone

from webbuddy.intelligence.source import AsSource

IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
BRACKET_RE = re.compile(r"\[([^\]]*)\]")
VERSION_RE = re.compile(r"^(.+?)[-_]v(\d+)$", re.IGNORECASE)

ENVIRONMENT_TOKENS = frozenset({
    "prod", "production", "live",
    "staging", "stage", "stg", "preprod", "demo", "preview", "uat",
    "dev", "development", "develop",
    "test", "testing", "qa", "sandbox", "beta", "alpha",
    "internal", "int", "intranet", "admin", "manage", "mgmt", "corp", "vpn",
})
ENVIRONMENT_MAP = {
    "prod":        "production",  "production":  "production",
    "live":        "production",  "www":         "production",
    "app":         "production",  "api":         "production",
    "web":         "production",  "m":           "production",
    "staging":     "staging",     "stage":       "staging",
    "stg":         "staging",     "preprod":     "staging",
    "demo":        "staging",     "preview":     "staging",
    "uat":         "staging",
    "dev":         "development", "development": "development",
    "develop":     "development",
    "test":        "testing",     "testing":     "testing",
    "qa":          "testing",     "sandbox":     "testing",
    "beta":        "testing",     "alpha":       "testing",
    "internal":    "internal",    "int":         "internal",
    "intranet":    "internal",    "admin":       "internal",
    "manage":      "internal",    "mgmt":        "internal",
    "corp":        "internal",    "vpn":         "internal",
}
# Lower wins; non-prod beats production
ENVIRONMENT_PRIORITY = {"internal": 0, "testing": 1, "development": 2, "staging": 3, "production": 4}
PREDICTED_ENVIRONMENTS = frozenset({"prod", "staging", "dev", "test", "qa", "uat"})

PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

FRAMEWORKS = {
    "spring":    "Spring Boot", "laravel":  "Laravel",
    "django":    "Django",      "rails":    "Ruby on Rails",
    "express":   "Node/Express","asp.net":  "ASP.NET",
    "flask":     "Flask",       "next.js":  "Next.js",
    "nuxt":      "Nuxt.js",     "wordpress":"WordPress",
    "drupal":    "Drupal",      "joomla":   "Joomla",
    "symfony":   "Symfony",     "codeigniter": "CodeIgniter",
}
LANGUAGES = {
    "php": "PHP",     "java": "Java",   "node.js": "Node.js",
    "python": "Python","ruby": "Ruby",   "go": "Go",
    "c#": "C#/.NET",  ".net": "C#/.NET",
}
WEB_SERVERS = frozenset({"nginx", "apache", "iis", "litespeed", "caddy", "gunicorn", "tomcat", "jetty"})
NOTABLE_SERVICES = (
    "Jenkins", "Grafana", "Kibana", "Elasticsearch", "GitLab",
    "Jira", "Confluence", "Vault", "Prometheus", "Portainer",
    "phpMyAdmin", "Adminer", "SonarQube", "ArgoCD", "Traefik", "Splunk",
)
CDN_MAP = {
    "cloudflare": "Cloudflare", "cloudfront": "AWS CloudFront",
    "akamai": "Akamai",         "fastly": "Fastly",
    "varnish": "Varnish",       "amazon cloudfront": "AWS CloudFront",
}
CLOUD_DOMAIN_MAP = {
    "amazonaws.com": "AWS",  "s3.amazonaws.com": "AWS",
    "cloudfront.net": "AWS", "elasticbeanstalk.com": "AWS",
    "blob.core.windows.net": "Azure",  "azureedge.net": "Azure",
    "azurewebsites.net": "Azure",
    "storage.googleapis.com": "GCP",   "appspot.com": "GCP",
    "run.app": "GCP",
    "digitaloceanspaces.com": "DigitalOcean",
    "firebaseio.com": "Firebase",      "web.app": "Firebase",
    "netlify.app": "Netlify",          "vercel.app": "Vercel",
}
CLOUD_TECHNOLOGY_MAP = (
    (("amazon", "cloudfront"),                     "AWS"),
    (("azure",),                                   "Azure"),
    (("google cloud", "google app engine", "gcp"), "GCP"),
)

# (subdomain keywords, endpoint keywords, type, reason, priority)
HIGH_VALUE_TARGETS = [
    ({"jenkins"},                    {"/job", "/configure"},              "ci_cd",
     "Jenkins CI/CD server - code execution and pipeline access",         "critical"),
    ({"gitlab"},                     {"/-/", "/api/v4"},                  "ci_cd",
     "GitLab instance - source code access and pipeline control",         "critical"),
    ({"argocd", "argo"},             set(),                               "ci_cd",
     "ArgoCD - Kubernetes deployment control",                            "critical"),
    ({"portainer"},                  set(),                               "container_mgmt",
     "Portainer - Docker container management interface",                 "critical"),
    ({"phpmyadmin", "pma"},          set(),                               "database",
     "phpMyAdmin - direct database management interface",                 "critical"),
    ({"adminer"},                    set(),                               "database",
     "Adminer - direct database access interface",                        "critical"),
    ({"jira"},                       set(),                               "project_mgmt",
     "Jira - internal issue tracking and project documentation",          "high"),
    ({"confluence"},                 set(),                               "project_mgmt",
     "Confluence - internal knowledge base and documentation",            "high"),
    ({"grafana"},                    {"/api/datasources", "/d/"},         "monitoring",
     "Grafana - infrastructure metrics, potential credential reuse",       "high"),
    ({"kibana"},                     {"/app/kibana", "/app/discover"},    "logging",
     "Kibana - log access, potential sensitive data in logs",             "high"),
    ({"splunk"},                     set(),                               "logging",
     "Splunk - log aggregation and sensitive data exposure",              "high"),
    ({"sonarqube", "sonar"},         set(),                               "code_quality",
     "SonarQube - code quality dashboard and potential code access",      "medium"),
    ({"swagger", "api-docs"},        {"/swagger", "/api-docs", "/openapi"}, "api_docs",
     "API documentation - full attack surface enumeration",               "medium"),
    ({"admin", "administrator",
      "manage", "management",
      "panel", "dashboard",
      "backoffice"},                 {"/admin", "/administrator"},        "admin_panel",
     "Admin interface - privilege escalation and unauthorized access",     "high"),
    (set(),                          {"/login", "/oauth", "/sso", "/saml/", "/auth/"}, "auth_endpoint",
     "Authentication endpoint - credential attacks and OAuth flows",      "high"),
    (set(),                          {"/upload", "/import", "/attach"},   "file_upload",
     "File upload endpoint - file upload vulnerability potential",        "high"),
]
MAX_ENDPOINTS_PER_TYPE = 3

INTERNAL_KEYWORDS = ("admin", "internal", "intranet", "private", "manage", "mgmt", "corp", "vpn")
PANEL_KEYWORDS = ("admin", "panel", "dashboard", "jenkins", "grafana", "kibana", "portainer")
OLD_CVE_RE = re.compile(r"CVE-(201[0-9]|202[01])-", re.IGNORECASE)


class TargetProfiler:
    def __init__(self, source):
        self.source = AsSource(source)
        self.workspace = self.source.workspace

    def Analyze(self, shouldPredict: bool = False) -> dict:
        Data = self.LoadData()
        return {
            "target":            Data["target"],
            "generated_at":      datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "surface_summary":   self.Surface(Data),
            "environments":      self.Environments(Data["subdomains"]),
            "technology_stack":  self.TechnologyStack(Data),
            "security_posture":  self.SecurityPosture(Data),
            "high_value_targets": self.HighValueTargets(Data),
            "naming_patterns":   self.NamingPatterns(Data["subdomains"], shouldPredict),
        }

    def Save(self, profile: dict) -> None:
        # Published in-memory for downstream engines
        self.source.SetProduct("profile.json", profile)

    def LoadData(self) -> dict:
        State = self.source.Json("state.json") or {}
        Correlation = self.source.Json("correlation.json") or {}
        Findings = Correlation.get("findings") or self.source.Json("findings.json") or []
        return {
            "target":        State.get("target") or "unknown",
            "modules":       State.get("modules", {}),
            "subdomains":    self.source.Lines("subdomains.txt"),
            "endpoints":     self.source.Lines("endpoints.txt"),
            "parameters":    self.source.Lines("parameters.txt"),
            "api_endpoints": self.source.Lines("api_endpoints.txt"),
            "technology":    self.source.Lines("technology.txt"),
            "cloud_buckets": self.source.Lines("buckets.txt"),
            "findings":      Findings,
        }

    def Surface(self, data: dict) -> dict:
        Parsed = self.ParseTechnologyLines(data["technology"])
        UniqueIps = {Host["ip"] for Host in Parsed if Host["ip"]}
        IpRanges = {f"{Ip.rsplit('.', 1)[0]}.0/24" for Ip in UniqueIps}
        return {
            "total_subdomains":  len(data["subdomains"]),
            "live_hosts":        len(Parsed),
            "total_endpoints":   len(data["endpoints"]),
            "total_parameters":  len(data["parameters"]),
            "api_endpoints":     len(data["api_endpoints"]),
            "cloud_assets":      len(data["cloud_buckets"]),
            "unique_ips":        len(UniqueIps),
            "ip_ranges":         sorted(IpRanges),
        }

    def Environments(self, subdomains: list[str]) -> dict:
        Environments: dict[str, list[str]] = {
            "production": [], "staging": [], "development": [],
            "testing": [], "internal": [], "unknown": [],
        }
        for Subdomain in subdomains:
            Label = Subdomain.split(".")[0].lower()
            BestEnvironment = None
            BestPriority = 999
            # Highest-priority token across the label wins
            for Candidate in [Label] + re.split(r"[-_]", Label):
                Environment = ENVIRONMENT_MAP.get(Candidate)
                if Environment and ENVIRONMENT_PRIORITY[Environment] < BestPriority:
                    BestPriority = ENVIRONMENT_PRIORITY[Environment]
                    BestEnvironment = Environment
            Environments[BestEnvironment or "unknown"].append(Subdomain)
        return Environments

    def TechnologyStack(self, data: dict) -> dict:
        Parsed = self.ParseTechnologyLines(data["technology"])

        TechnologyCounts: dict[str, int] = {}
        for Host in Parsed:
            for Technology in Host["technologies"]:
                TechnologyCounts[Technology] = TechnologyCounts.get(Technology, 0) + 1

        FrameworkScore: dict[str, int] = {}
        LanguageScore:  dict[str, int] = {}
        WebServers:     dict[str, int] = {}
        for Technology, Count in TechnologyCounts.items():
            Lower = Technology.lower()
            for Key, Framework in FRAMEWORKS.items():
                if Key in Lower:
                    FrameworkScore[Framework] = FrameworkScore.get(Framework, 0) + Count
            for Key, Language in LANGUAGES.items():
                if Key in Lower:
                    LanguageScore[Language] = LanguageScore.get(Language, 0) + Count
            for Server in WEB_SERVERS:
                if Server in Lower:
                    Name = Server.capitalize()
                    WebServers[Name] = WebServers.get(Name, 0) + Count

        Notable = [Service for Service in NOTABLE_SERVICES
                   if any(Service.lower() in Technology.lower() for Technology in TechnologyCounts)]

        return {
            "primary_framework": max(FrameworkScore, key=FrameworkScore.get) if FrameworkScore else "",
            "primary_language":  max(LanguageScore, key=LanguageScore.get) if LanguageScore else "",
            "web_servers":       WebServers,
            "cloud_providers":   self.DetectCloud(data["cloud_buckets"], TechnologyCounts),
            "cdn_waf":           self.DetectCdn(TechnologyCounts),
            "notable_services":  Notable,
            "top_technologies":  dict(sorted(TechnologyCounts.items(), key=lambda item: -item[1])[:20]),
        }

    def DetectCloud(self, buckets: list[str], counts: dict) -> dict:
        Providers: dict[str, int] = {}
        for Bucket in buckets:
            Lower = Bucket.lower()
            for Domain, Provider in CLOUD_DOMAIN_MAP.items():
                if Domain in Lower:
                    Providers[Provider] = Providers.get(Provider, 0) + 1
                    break
        for Technology, Count in counts.items():
            Lower = Technology.lower()
            for Keywords, Provider in CLOUD_TECHNOLOGY_MAP:
                if any(Keyword in Lower for Keyword in Keywords):
                    Providers[Provider] = Providers.get(Provider, 0) + Count
                    break
        return Providers

    def DetectCdn(self, counts: dict) -> dict:
        Providers: dict[str, int] = {}
        for Technology, Count in counts.items():
            Lower = Technology.lower()
            for Key, Name in CDN_MAP.items():
                if Key in Lower:
                    Providers[Name] = Providers.get(Name, 0) + Count
                    break
        return Providers

    def SecurityPosture(self, data: dict) -> dict:
        Urls = [Line.split()[0].lower() for Line in data["technology"] if Line.split()]
        HttpsCount = sum(1 for Url in Urls if Url.startswith("https://"))
        HttpCount = sum(1 for Url in Urls if Url.startswith("http://"))
        Total = HttpsCount + HttpCount

        ExposedInternal = sum(1 for Url in Urls if any(Keyword in Url for Keyword in INTERNAL_KEYWORDS))
        OutdatedCount = sum(1 for Finding in data["findings"] if OLD_CVE_RE.search(Finding.get("title") or ""))
        OpenAdminCount = sum(
            1 for Finding in data["findings"]
            if Finding.get("exposure") == "public_no_auth"
            and any(Keyword in (Finding.get("title") or "").lower() for Keyword in PANEL_KEYWORDS)
        )

        return {
            "https_percentage":       round(100.0 * HttpsCount / Total, 1) if Total else 0.0,
            "http_only_count":        HttpCount,
            "exposed_internal_count": ExposedInternal,
            "outdated_software_count": OutdatedCount,
            "open_admin_panels":      OpenAdminCount,
        }

    def HighValueTargets(self, data: dict) -> list[dict]:
        Targets: list[dict] = []
        Seen: set = set()
        Labels = [(Subdomain.split(".")[0].lower(), Subdomain) for Subdomain in data["subdomains"]]

        def Add(asset: str, kind: str, reason: str, priority: str) -> bool:
            if (asset, kind) in Seen:
                return False
            Seen.add((asset, kind))
            Targets.append({"asset": asset, "type": kind, "reason": reason, "priority": priority})
            return True

        for SubdomainKeywords, EndpointKeywords, Kind, Reason, Priority in HIGH_VALUE_TARGETS:
            if SubdomainKeywords:
                for Label, Subdomain in Labels:
                    if (set(re.split(r"[-_]", Label)) | {Label}) & SubdomainKeywords:
                        Add(Subdomain, Kind, Reason, Priority)
            if EndpointKeywords:
                Added = 0
                for Endpoint in data["endpoints"]:
                    Lower = Endpoint.lower()
                    if any(Keyword in Lower for Keyword in EndpointKeywords) and Add(Endpoint, Kind, Reason, Priority):
                        Added += 1
                        if Added >= MAX_ENDPOINTS_PER_TYPE:
                            break

        Targets.sort(key=lambda target: PRIORITY_ORDER.get(target["priority"], 99))
        return Targets

    def NamingPatterns(self, subdomains: list[str], shouldPredict: bool) -> list[dict]:
        Patterns: list[dict] = []
        Base = BaseDomain(subdomains)
        Labels = [Subdomain.split(".")[0].lower() for Subdomain in subdomains if Subdomain]

        # {service}-{env}
        ServiceEnvs: dict[str, set] = {}
        for Label in Labels:
            Tokens = re.split(r"[-_]", Label)
            if len(Tokens) >= 2 and Tokens[-1] in ENVIRONMENT_TOKENS:
                Service = "-".join(Tokens[:-1])
                if Service:
                    ServiceEnvs.setdefault(Service, set()).add(Tokens[-1])

        for Service, FoundEnvironments in ServiceEnvs.items():
            if len(FoundEnvironments) < 2:
                continue
            Predictions = [f"{Service}-{Environment}.{Base}" for Environment in sorted(PREDICTED_ENVIRONMENTS - FoundEnvironments)[:4]] if shouldPredict else []
            Patterns.append({
                "pattern":     f"{{{Service}}}-{{env}}",
                "examples":    [f"{Service}-{Environment}.{Base}" for Environment in sorted(FoundEnvironments)[:4]],
                "predictions": Predictions,
            })

        # {service}-v{N}
        ServiceVersions: dict[str, set] = {}
        for Label in Labels:
            Match = VERSION_RE.match(Label)
            if Match:
                ServiceVersions.setdefault(Match.group(1), set()).add(int(Match.group(2)))

        for Service, Versions in ServiceVersions.items():
            if len(Versions) < 2:
                continue
            Patterns.append({
                "pattern":     f"{{{Service}}}-v{{N}}",
                "examples":    [f"{Service}-v{Version}.{Base}" for Version in sorted(Versions)[:4]],
                "predictions": [f"{Service}-v{max(Versions) + 1}.{Base}"] if shouldPredict else [],
            })

        return Patterns

    def ParseTechnologyLines(self, lines: list[str]) -> list[dict]:
        # Line format: url [status] [title] [server,tech] [ip]
        Result = []
        for Line in lines:
            Tokens = Line.split()
            if not Tokens or not Tokens[0].startswith("http"):
                continue
            Url = Tokens[0]
            Rest = Line[len(Url):]
            IpMatch = IP_RE.search(Rest)
            Technologies: list[str] = []
            for Group in BRACKET_RE.findall(Rest):
                Group = Group.strip()
                if not Group or Group.isdigit() or IP_RE.fullmatch(Group):
                    continue
                Technologies += [Item.strip() for Item in Group.split(",")
                                 if Item.strip() and not Item.strip().isdigit()]
            Result.append({
                "url":          Url,
                "ip":           IpMatch.group(1) if IpMatch else "",
                "technologies": Technologies,
            })
        return Result


def BaseDomain(subdomains: list[str]) -> str:
    Counts: dict[str, int] = {}
    for Subdomain in subdomains:
        Parts = Subdomain.split(".")
        if len(Parts) >= 2:
            Base = ".".join(Parts[-2:])
            Counts[Base] = Counts.get(Base, 0) + 1
    return max(Counts, key=Counts.get) if Counts else "example.com"
