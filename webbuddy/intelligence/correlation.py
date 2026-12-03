import gzip
import io
import json
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from webbuddy.core.database import ResolveDatabasePath
from webbuddy.intelligence import actions
from webbuddy.intelligence.findings import FindingsEngine
from webbuddy.intelligence.source import AsSource, ScanSource

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
# Per-user cache, not a shared world-writable temp dir
CACHE_DIRECTORY = os.path.join(os.path.expanduser("~"), ".webbuddy", "cache")
KEV_CACHE = os.path.join(CACHE_DIRECTORY, "kev.json")
EPSS_CACHE = os.path.join(CACHE_DIRECTORY, "epss.json")

# 0-100
IMPACT: dict[str, float] = {
    "critical": 100, "high": 70, "medium": 40, "low": 20, "info": 5,
}
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# 0..1, multiplied
EXPOSURE_FACTOR: dict[str, float] = {
    "public_no_auth":   1.0,
    "public_with_auth": 0.6,
    "conditional":      0.3,
    "internal":         0.25,
}
# Lower = more exposed
EXPOSURE_ORDER: dict[str, int] = {
    "public_no_auth": 0, "public_with_auth": 1, "conditional": 2, "internal": 3,
}
CONFIDENCE_FACTOR: dict[str, float] = {
    "confirmed": 1.0, "probable": 0.65, "candidate": 0.4,
}
CONFIDENCE_ORDER: dict[str, int] = {"confirmed": 0, "probable": 1, "candidate": 2}
CONFIDENCE_LEVELS = ("candidate", "probable", "confirmed")

CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
TAKEOVER_RE = re.compile(r"(takeover|dangling|cname)", re.IGNORECASE)
DEFAULT_CREDENTIAL_RE = re.compile(r"(default.login|default.cred|default.password)", re.IGNORECASE)
OPEN_BUCKET_RE = re.compile(r"(open cloud|world-readable)", re.IGNORECASE)
NONPRODUCTION_RE = re.compile(
    r"^(dev|staging|stage|test|testing|uat|qa|internal|preprod|demo|beta|sandbox)\.",
    re.IGNORECASE,
)
SENSITIVE_BUCKET_RE = re.compile(
    r"(backup|dump|db|database|config|credentials|prod|production|export|data)",
    re.IGNORECASE,
)

SAAS_PANELS = (
    "jenkins", "grafana", "kibana", "phpmyadmin", "portainer",
    "sonarqube", "vault", "consul", "prometheus", "gitlab",
)

TAKEOVER_SERVICES: dict[str, re.Pattern] = {
    "github.io":         re.compile(r"(^|\.)github\.io$"),
    "herokuapp.com":     re.compile(r"(^|\.)herokuapp\.com$"),
    "azurewebsites.net": re.compile(r"(^|\.)azurewebsites\.net$"),
    "netlify.app":       re.compile(r"(^|\.)netlify\.app$"),
    "surge.sh":          re.compile(r"(^|\.)surge\.sh$"),
    "s3-website":        re.compile(r"\.s3-website[.-][a-z0-9.-]*amazonaws\.com$"),
}

# First match wins
FINDING_CLASSES = (
    (re.compile(r"open cloud|world-readable|bucket"), "bucket"),
    (re.compile(r"takeover|dangling"), "takeover"),
    (re.compile(r"\.git|\.env|backup|vcs|config file|source"), "exposed_file"),
    (re.compile(r"secret|api[_-]?key|private key|token|credential"), "secret"),
    (re.compile(r"graphql"), "graphql"),
    (re.compile(r"swagger|openapi|api doc"), "api_docs"),
    (re.compile(r"sql|xss|ssrf|ssti|lfi|traversal|command inj|open redirect|idor|injection"), "injection"),
    (re.compile(r"cve-\d{4}"), "cve"),
    (re.compile(r"admin|panel|dashboard|jenkins|grafana|kibana"), "admin"),
    (re.compile(r"reflected"), "reflected"),
    (re.compile(r"subdomain"), "subdomain"),
)

CLOUD_KEYWORDS = ("aws", "s3", "gcp", "google", "azure", "cloud", "digitalocean", "spaces")

STEP_ORDER = {"access": 0, "vulnerability": 1, "credential": 2, "impact": 3}
STEP_VERBS = {
    "access":        "access",
    "vulnerability": "exploit",
    "credential":    "leverage",
    "impact":        "reach",
}

SIGNAL_LABELS = {
    "default_creds": "default credentials", "open_bucket": "open cloud storage",
    "secrets": "leaked secrets", "takeover": "subdomain takeover",
    "exposed_file": "exposed source/config", "injection": "injectable params",
    "graphql": "GraphQL surface", "admin_panel": "admin panels",
    "debug_endpoint": "debug endpoints", "nonprod": "non-prod exposure",
}


class CorrelationEngine:
    def __init__(self, source: ScanSource | str):
        self.source = AsSource(source)
        self.workspace = self.source.workspace
        self.environments = self.LoadEnvironments()
        self.cdnhosts, self.iphosts = self.LoadInfrastructure()
        self.kev = self.LoadKev()
        self.epss = self.LoadEpss()

    def LoadKev(self) -> set[str]:
        # CISA known-exploited catalogue, cached 7d
        Data = None
        try:
            if os.path.isfile(KEV_CACHE) and time.time() - os.path.getmtime(KEV_CACHE) < 7 * 86400:
                with open(KEV_CACHE, encoding="utf-8") as File:
                    Data = json.load(File)
        except (OSError, ValueError):
            Data = None
        if Data is None:
            try:
                Request = urllib.request.Request(KEV_URL, headers={"User-Agent": "webbuddy"})
                with urllib.request.urlopen(Request, timeout=20) as Response:
                    Raw = Response.read()
                Data = json.loads(Raw)
            except Exception:
                return set()
            try:
                os.makedirs(CACHE_DIRECTORY, exist_ok=True)
                with open(KEV_CACHE, "wb") as File:
                    File.write(Raw)
            except OSError:
                pass
        try:
            return {Entry["cveID"].upper() for Entry in Data.get("vulnerabilities", []) if Entry.get("cveID")}
        except Exception:
            return set()

    def LoadEpss(self) -> dict[str, float]:
        # FIRST EPSS exploit probabilities, cached 1d
        try:
            if os.path.isfile(EPSS_CACHE) and time.time() - os.path.getmtime(EPSS_CACHE) < 86400:
                with open(EPSS_CACHE, encoding="utf-8") as File:
                    return {Key.upper(): Value for Key, Value in json.load(File).items()}
        except (OSError, ValueError, AttributeError):
            pass
        try:
            Request = urllib.request.Request(EPSS_URL, headers={"User-Agent": "webbuddy"})
            with urllib.request.urlopen(Request, timeout=30) as Response:
                Raw = gzip.decompress(Response.read())
        except Exception:
            return {}
        Scores: dict[str, float] = {}
        for Line in io.StringIO(Raw.decode(errors="ignore")):
            Line = Line.strip()
            if not Line or Line.startswith("#") or Line.startswith("cve,"):
                continue
            Parts = Line.split(",")
            if len(Parts) >= 2 and Parts[0].upper().startswith("CVE-"):
                try:
                    Scores[Parts[0].upper()] = float(Parts[1])
                except ValueError:
                    continue
        try:
            os.makedirs(CACHE_DIRECTORY, exist_ok=True)
            with open(EPSS_CACHE, "w", encoding="utf-8") as File:
                json.dump(Scores, File)
        except OSError:
            pass
        return Scores

    def LoadInfrastructure(self) -> tuple[set[str], dict[str, set[str]]]:
        # CDN-fronted hosts, and IP -> hosts sharing it (CDN edge IPs excluded)
        CdnHosts: set[str] = set()
        CdnIps: set[str] = set()
        IpHosts: dict[str, set[str]] = {}
        for Record in self.source.Jsonl("technology.json"):
            Host = self.Host(Record.get("url", ""))
            Ips = Record.get("a") or []
            if Record.get("cdn"):
                CdnIps.update(Ips)
                if Host:
                    CdnHosts.add(Host)
            if Host:
                for Ip in Ips:
                    IpHosts.setdefault(Ip, set()).add(Host)
        return CdnHosts, {Ip: Hosts for Ip, Hosts in IpHosts.items() if Ip not in CdnIps}

    def LoadEnvironments(self) -> set[str]:
        # Non-production subdomains from the profiler, if it ran
        Profile = self.source.Json("profile.json")
        if not isinstance(Profile, dict):
            return set()
        Environments = Profile.get("environments") or {}
        return {Subdomain.lower()
                for Name in ("staging", "development", "testing")
                for Subdomain in Environments.get(Name) or []}

    def LoadFindings(self) -> list[dict]:
        return FindingsEngine(self.source).Analyze()

    def RunCorrelations(self, findings: list[dict]) -> list[dict]:
        for Finding in findings:
            Finding.setdefault("related", [])
            Finding.setdefault("correlated_rules", [])
            Finding.setdefault("exposure", self.InitialExposure(Finding))
            Finding.setdefault("confidence", self.InitialConfidence(Finding))
            Finding.setdefault("score", 0.0)

        self.RuleSubdomainBucket(findings)
        self.RuleTechnologyVulnerability(findings)
        self.RuleIpOverlap(findings)
        self.RuleTakeoverCandidates(findings)

        self.RuleAdminDefaultCredentials(findings)
        self.RuleSecretsApiEndpoints(findings)
        self.RuleOpenBucketSensitive(findings)

        self.RuleNonProductionExposed(findings)
        self.RuleSaasPanels(findings)
        self.RuleNonHttpsInfrastructure(findings)
        self.RuleTakeoverPatterns(findings)

        self.RunCrossScanRules(findings)

        # Feed the score
        self.PromoteConfidence(findings)
        self.BlastRadius(findings)

        for Finding in findings:
            Finding["score"] = self.Score(Finding)
            Finding["next_action"] = actions.FindingAction(Finding)

        Clustered = self.ClusterFindings(findings)
        for Index, Finding in enumerate(Clustered, 1):
            Finding["rank"] = Index
        return Clustered

    def RankKey(self, finding: dict) -> tuple:
        # Score desc; confidence then severity break ties
        return (-finding.get("score", 0),
                CONFIDENCE_ORDER.get(finding.get("confidence", "probable"), 1),
                SEVERITY_ORDER.get(finding.get("severity", "info"), 9))

    def PromoteConfidence(self, findings: list[dict]) -> None:
        # Same host+class from 2+ modules corroborates
        Groups: dict[tuple[str, str], list[dict]] = {}
        for Finding in findings:
            Host = self.Host(Finding.get("target", ""))
            if Host:
                Groups.setdefault((Host, self.FindingClass(Finding)), []).append(Finding)
        for Group in Groups.values():
            Modules = {Module for Finding in Group for Module in Finding.get("source_modules", [])}
            if len(Modules) < 2:
                continue
            for Finding in Group:
                Current = Finding.get("confidence", "probable")
                Index = CONFIDENCE_LEVELS.index(Current) if Current in CONFIDENCE_LEVELS else 1
                if Index < len(CONFIDENCE_LEVELS) - 1:
                    Finding["confidence"] = CONFIDENCE_LEVELS[Index + 1]
                    Finding["correlated_rules"].append("corroborated-multi-module")

    def BlastRadius(self, findings: list[dict]) -> None:
        # Hosts reachable via a shared IP
        ReachByHost: dict[str, int] = {}
        for Finding in findings:
            Host = self.Host(Finding.get("target", ""))
            if not Host:
                Finding["blast_radius"] = 1
                continue
            if Host not in ReachByHost:
                Reach = {Host}
                for Hosts in self.iphosts.values():
                    if Host in Hosts:
                        Reach |= Hosts
                ReachByHost[Host] = len(Reach)
            Finding["blast_radius"] = ReachByHost[Host]

    def FindingClass(self, finding: dict) -> str:
        Blob = (finding.get("title", "") + " " + finding.get("details", "")).lower()
        for Pattern, Kind in FINDING_CLASSES:
            if Pattern.search(Blob):
                return Kind
        return finding.get("severity", "info")

    def ClusterFindings(self, findings: list[dict]) -> list[dict]:
        # Collapse same host+class+severity below high into one card
        Clustered: list[dict] = []
        Buckets: dict[tuple[str, str, str], list[dict]] = {}
        for Finding in findings:
            Severity = Finding.get("severity", "info")
            Host = self.Host(Finding.get("target", ""))
            if Severity in ("critical", "high") or not Host:
                Clustered.append(Finding)
                continue
            Buckets.setdefault((Host, self.FindingClass(Finding), Severity), []).append(Finding)
        for (Host, Kind, Severity), Group in Buckets.items():
            if len(Group) == 1:
                Clustered.append(Group[0])
                continue
            Representative = dict(max(Group, key=lambda finding: finding.get("score", 0)))
            Representative["cluster_count"] = len(Group)
            Representative["cluster_samples"] = [Member.get("target", "") for Member in Group[:8]]
            Representative["title"] = f"{Representative.get('title', Kind)} (+{len(Group) - 1} more on {Host})"
            Clustered.append(Representative)
        Clustered.sort(key=self.RankKey)
        return Clustered

    def Score(self, finding: dict) -> float:
        # Impact x likelihood, then a capped reach bump
        Impact = IMPACT.get(finding.get("severity", "info"), 5)
        Exposure = EXPOSURE_FACTOR.get(finding.get("exposure", "conditional"), 0.3)
        Confidence = CONFIDENCE_FACTOR.get(finding.get("confidence", "probable"), 0.65)
        Exploit = self.ExploitFactor(finding)

        Likelihood = Exposure * Exploit * Confidence
        Reach = finding.get("blast_radius", 1)
        ReachMultiplier = min(1.25, 1.0 + 0.02 * (Reach - 1))
        Final = min(100.0, Impact * Likelihood * ReachMultiplier)

        finding["impact"] = Impact
        finding["likelihood"] = round(Likelihood, 3)
        finding["score_breakdown"] = {
            "impact":       Impact,
            "exposure":     round(Exposure, 2),
            "exploit":      round(Exploit, 2),
            "confidence":   round(Confidence, 2),
            "blast_radius": Reach,
            "kev":          bool(finding.get("kev")),
            "epss":         finding.get("epss"),
        }
        return round(Final, 1)

    def Cves(self, finding: dict) -> set[str]:
        return {Cve.upper() for Cve in CVE_RE.findall(finding.get("title", "") + " " + finding.get("details", ""))}

    def ExploitFactor(self, finding: dict) -> float:
        # 0..1 exploitability
        Rules = finding.get("correlated_rules", [])
        Title = finding.get("title", "").lower()
        Blob = Title + " " + " ".join(Rules).lower()

        Best = 0.5
        if "default" in Blob and "cred" in Blob:
            Best = max(Best, 1.0)
        if "open-bucket" in Blob or self.IsOpenBucket(finding):
            Best = max(Best, 1.0)
        if "takeover" in Blob:
            Best = max(Best, 0.9)
        if "secret" in Blob:
            Best = max(Best, 0.85)
        # Known exploited in the wild
        Cves = self.Cves(finding)
        if Cves & self.kev:
            finding["kev"] = True
            Best = max(Best, 1.0)
        if self.epss and Cves:
            Epss = max((self.epss.get(Cve, 0.0) for Cve in Cves), default=0.0)
            if Epss > 0:
                finding["epss"] = round(Epss, 4)
                Best = max(Best, 0.5 + Epss * 0.5)
        Cvss = finding.get("cvss")
        if isinstance(Cvss, (int, float)) and Cvss > 0:
            Best = max(Best, min(0.95, 0.4 + (Cvss / 10.0) * 0.55))
        elif Cves:
            Best = max(Best, 0.8)
        if "saas-panel" in Blob:
            Best = max(Best, 0.6)
        if "admin" in Blob:
            Best = max(Best, 0.55)

        Depth = len(set(Rules))
        if Depth >= 2:
            Best = min(1.0, Best + 0.05 * (Depth - 1))

        # WAF discount
        if self.Host(finding.get("target", "")) in self.cdnhosts:
            Best *= 0.7
        return min(1.0, Best)

    def RaiseExposure(self, finding: dict, level: str) -> None:
        # Most exposed wins
        Current = finding.get("exposure", "conditional")
        if EXPOSURE_ORDER.get(level, 2) < EXPOSURE_ORDER.get(Current, 2):
            finding["exposure"] = level

    def GroupByHost(self, findings: list[dict]) -> dict[str, list[dict]]:
        # URL-targeted findings, best score first
        Groups: dict[str, list[dict]] = {}
        for Finding in findings:
            Target = Finding.get("target", "")
            Host = self.Host(Target) if "://" in Target else ""
            if Host:
                Groups.setdefault(Host, []).append(Finding)
        for Group in Groups.values():
            Group.sort(key=lambda finding: finding.get("score", 0), reverse=True)
        return Groups

    def BuildAttackPaths(self, correlated: list[dict]) -> list[dict]:
        Paths: list[dict] = []
        Groups = self.GroupByHost(correlated)
        for Host, Group in sorted(Groups.items(), key=lambda item: -item[1][0].get("score", 0)):
            if len(Group) < 2:
                continue
            Steps = self.BuildSteps(Group)
            Paths.append({
                "id":             f"path-{len(Paths) + 1:03d}",
                "score":          round(Group[0].get("score", 0), 1),
                "title":          self.PathTitle(Host, Steps),
                "host":           Host,
                "steps":          Steps,
                "narrative":      self.BuildNarrative(Host, Steps),
                "affected_hosts": [Host],
            })
        return Paths

    def BuildCrossHostPaths(self, correlated: list[dict], start: int) -> list[dict]:
        Paths: list[dict] = []
        Index = start

        # Leaked cloud credential (host A) -> storage (host B)
        CloudSecrets = [Finding for Finding in correlated
                        if "javascript" in Finding.get("source_modules", [])
                        and "secret" in Finding.get("title", "").lower()
                        and any(Keyword in (Finding.get("title", "") + Finding.get("details", "")).lower()
                                for Keyword in CLOUD_KEYWORDS)]
        CloudAssets = [Finding for Finding in correlated if "cloud" in Finding.get("source_modules", [])]
        if CloudSecrets and CloudAssets:
            Secret = max(CloudSecrets, key=lambda finding: finding.get("score", 0))
            Storage = max(CloudAssets, key=lambda finding: finding.get("score", 0))
            if self.Host(Secret.get("target", "")) != self.Host(Storage.get("target", "")):
                Paths.append(self.CrossPath(
                    Index, "Cloud credential to storage pivot",
                    [(Secret, "credential"), (Storage, "impact")],
                    "A cloud key leaked in JavaScript on one host unlocks storage on another."))
                Index += 1

        # Lateral movement across hosts sharing an IP
        IpClusters: dict[str, list[dict]] = {}
        for Finding in correlated:
            for Related in Finding.get("related", []):
                if Related.get("module") == "technology" and "Shared IP" in Related.get("title", ""):
                    IpClusters.setdefault(Related.get("target", ""), []).append(Finding)
        for Ip, Group in IpClusters.items():
            Hosts = {self.Host(Finding.get("target", "")) for Finding in Group} - {""}
            if len(Hosts) < 2:
                continue
            Group.sort(key=lambda finding: finding.get("score", 0), reverse=True)
            Lead = Group[0]
            if Lead.get("score", 0) < 30:
                continue
            LeadHost = self.Host(Lead.get("target", ""))
            Pivot = next(Finding for Finding in Group
                         if self.Host(Finding.get("target", "")) not in ("", LeadHost))
            Paths.append(self.CrossPath(
                Index, f"Lateral movement via shared host ({Ip})",
                [(Lead, "vulnerability"), (Pivot, "access")],
                f"Hosts {', '.join(sorted(Hosts)[:4])} share infrastructure; compromising one exposes the others."))
            Index += 1

        return Paths

    def CrossPath(self, index: int, title: str, steps: list[tuple], narrative: str) -> dict:
        Steps = []
        for Number, (Finding, StepType) in enumerate(steps, 1):
            Steps.append({
                "step":     Number,
                "finding":  Finding.get("title", "finding"),
                "target":   Finding.get("target", ""),
                "host":     self.Host(Finding.get("target", "")),
                "type":     StepType,
                "severity": Finding.get("severity", "info"),
                "score":    round(Finding.get("score", 0), 1),
            })
        Hosts = sorted({Step["host"] for Step in Steps if Step["host"]})
        return {
            "id":             f"path-{index:03d}",
            "score":          round(min(100.0, max(Step["score"] for Step in Steps) + 5), 1),
            "title":          title,
            "host":           Hosts[0] if Hosts else "",
            "cross_host":     True,
            "steps":          Steps,
            "narrative":      narrative,
            "affected_hosts": Hosts,
        }

    def BuildPriorityTargets(self, correlated: list[dict], paths: list[dict]) -> list[dict]:
        PathHosts: set[str] = set()
        for Path in paths:
            PathHosts.update(Path.get("affected_hosts", []))
            if Path.get("host"):
                PathHosts.add(Path["host"])

        Targets = []
        for Host, Group in self.GroupByHost(correlated).items():
            Signals, Reasons = self.HostSignals(Group)

            # Strongest finding dominates; breadth and signals only nudge
            Score = Group[0].get("score", 0)
            Score += min(12, (len(Group) - 1) * 2)
            Score += min(18, len(Signals) * 5)
            if Host in PathHosts:
                Score += 8
            Score = round(min(100.0, Score), 1)

            TopSeverity = min((Finding.get("severity", "info") for Finding in Group),
                              key=lambda severity: SEVERITY_ORDER.get(severity, 9))
            TopConfidence = min((Finding.get("confidence", "probable") for Finding in Group),
                                key=lambda confidence: CONFIDENCE_ORDER.get(confidence, 1))
            IsBehindCdn = Host in self.cdnhosts
            if IsBehindCdn:
                Reasons.append("Behind a CDN/WAF - origin hidden, edge filters attacks")
            Targets.append({
                "host":               Host,
                "score":              Score,
                "severity":           TopSeverity,
                "confidence":         TopConfidence,
                "behind_cdn":         IsBehindCdn,
                "finding_count":      len(Group),
                "signals":            sorted(Signals),
                "why":                Reasons,
                "recommended_action": self.RecommendedAction(Signals),
                "top_findings":       [Finding.get("title", "") for Finding in Group[:3]],
                "in_attack_path":     Host in PathHosts,
            })

        Targets.sort(key=lambda target: (
            -target["score"],
            CONFIDENCE_ORDER.get(target.get("confidence", "probable"), 1),
        ))
        for Index, Target in enumerate(Targets, 1):
            Target["rank"] = Index
        return Targets

    def HostSignals(self, findings: list[dict]) -> tuple[set[str], list[str]]:
        Signals: set[str] = set()
        Reasons: list[str] = []
        Blob = " ".join((Finding.get("title", "") + " " + Finding.get("details", "")).lower()
                        for Finding in findings)
        Rules = {Rule for Finding in findings for Rule in Finding.get("correlated_rules", [])}

        def Add(key: str, reason: str) -> None:
            if key not in Signals:
                Signals.add(key)
                Reasons.append(reason)

        # Real secrets, not "secret" in advice text
        IsSecret = any("secret" in Rule for Rule in Rules) or any(
            "javascript" in Finding.get("source_modules", []) and "secret" in Finding.get("title", "").lower()
            for Finding in findings)
        Hosts = {self.Host(Finding.get("target", "")) for Finding in findings}

        if OPEN_BUCKET_RE.search(Blob) or any("open-bucket" in Rule for Rule in Rules):
            Add("open_bucket", "Publicly readable cloud bucket")
        if IsSecret:
            Add("secrets", "Leaked secrets/keys in JavaScript")
        if CVE_RE.search(Blob):
            Add("cve", "Known CVE detected")
        if any("default" in Rule and "cred" in Rule for Rule in Rules) or ("default" in Blob and "cred" in Blob):
            Add("default_creds", "Default credentials accepted")
        if "takeover" in Blob or any("takeover" in Rule for Rule in Rules):
            Add("takeover", "Subdomain takeover candidate")
        if any(Word in Blob for Word in ("admin", "dashboard", "panel", "jenkins", "grafana", "kibana", "phpmyadmin")):
            Add("admin_panel", "Exposed admin/management interface")
        # Hostname-based, not substring ("actUATor")
        if any("dev-staging" in Rule for Rule in Rules) or any(NONPRODUCTION_RE.match(Host) for Host in Hosts if Host):
            Add("nonprod", "Non-production environment exposed")
        if any(Word in Blob for Word in ("sql", "rce", "ssrf", "ssti", "lfi", "traversal",
                                         "command injection", "open-redirect", "idor")):
            Add("injection", "Injectable/abusable parameters identified")
        if "credential in url" in Blob:
            Add("url_secret", "Credential exposed in a URL")
        if "exposed vcs" in Blob or "config file" in Blob:
            Add("exposed_file", "Exposed VCS/backup/config file")
        if "actuator" in Blob:
            Add("debug_endpoint", "Debug/actuator endpoint exposed")
        if "graphql" in Blob:
            Add("graphql", "GraphQL endpoint (introspection target)")
        if "api documentation" in Blob:
            Add("api_docs", "API documentation exposes the endpoint surface")
        if any(Finding.get("exposure") == "public_no_auth" for Finding in findings):
            Add("unauth", "Reachable without authentication")
        return Signals, Reasons

    def RecommendedAction(self, signals: set[str]) -> str:
        if "open_bucket" in signals:
            return "Enumerate the bucket and pull its contents; check for credentials or PII."
        if "default_creds" in signals:
            return "Log in with the default credentials and assess post-auth impact."
        if "takeover" in signals:
            return "Claim the dangling resource to confirm the takeover."
        if "secrets" in signals:
            return "Validate the leaked keys against their services for live access."
        if "exposed_file" in signals:
            return "Download the exposed file (.git/.env/backup) and mine it for source and credentials."
        if "url_secret" in signals:
            return "Validate the credential exposed in the URL and check where it leaks (logs, referrers)."
        if "debug_endpoint" in signals:
            return "Hit the actuator/debug endpoints for env, heapdump, and trace data leaking secrets."
        if "graphql" in signals:
            return "Run GraphQL introspection to dump the schema, then probe for authz gaps."
        if "cve" in signals:
            return "Confirm the CVE is exploitable on the running version, then build a PoC."
        if "admin_panel" in signals:
            return "Probe the admin interface for weak/default auth and known CVEs."
        if "injection" in signals:
            return "Fuzz the flagged parameters for SQLi / SSRF / RCE."
        if "nonprod" in signals:
            return "Review the non-prod host for debug endpoints and relaxed auth."
        return "Manually review the top findings and confirm exploitability."

    def Run(self) -> dict:
        Correlated = self.RunCorrelations(self.LoadFindings())
        Paths = self.BuildAttackPaths(Correlated)
        Paths += self.BuildCrossHostPaths(Correlated, len(Paths) + 1)
        Targets = self.BuildPriorityTargets(Correlated, Paths)

        for Target in Targets:
            Target["actions"] = actions.TargetActions(Target)
            Target["recommended_modules"] = sorted({Module for Action in Target["actions"]
                                                    for Module in Action.get("modules", [])})

        return {
            "workspace":        self.workspace,
            "generated_at":     datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finding_count":    len(Correlated),
            "path_count":       len(Paths),
            "target_count":     len(Targets),
            "summary":          self.Summary(Correlated, Paths, Targets),
            "findings":         Correlated,
            "attack_paths":     Paths,
            "priority_targets": Targets,
        }

    def Summary(self, findings: list[dict], paths: list[dict], targets: list[dict]) -> dict:
        Counts = {Severity: sum(1 for Finding in findings if Finding.get("severity") == Severity)
                  for Severity in ("critical", "high", "medium", "low", "info")}
        Confirmed = sum(1 for Finding in findings if Finding.get("confidence") == "confirmed")
        Kev = sum(1 for Finding in findings if Finding.get("kev"))
        HighEpss = sum(1 for Finding in findings if (Finding.get("epss") or 0) >= 0.5 and not Finding.get("kev"))
        AllSignals = {Signal for Target in targets for Signal in Target.get("signals", [])}

        Head = [f"{Counts[Severity]} {Severity}" for Severity in ("critical", "high") if Counts[Severity]]
        Verdict = next((Severity for Severity in ("critical", "high", "medium", "low") if Counts[Severity]), "info")
        Lines = [f"{len(findings)} findings" + (f" ({', '.join(Head)})" if Head else "")
                 + f"; {Confirmed} confirmed" + (f", {Kev} known-exploited (KEV)" if Kev else "")
                 + (f", {HighEpss} high-EPSS" if HighEpss else "")
                 + f"; {len(paths)} attack chain(s) across {len(targets)} priority host(s)."]
        if targets:
            Top = targets[0]
            Lines.append(f"Highest-priority target: {Top.get('host', '')} "
                         f"(score {Top.get('score', 0)}) -- {Top.get('recommended_action', '')}")
        Present = [Label for Signal, Label in SIGNAL_LABELS.items() if Signal in AllSignals]
        if Present:
            Lines.append("Attack surface highlights: " + ", ".join(Present) + ".")
        return {"verdict": Verdict, "text": " ".join(Lines),
                "counts": Counts, "confirmed": Confirmed, "kev": Kev, "high_epss": HighEpss}

    def Save(self, result: dict) -> None:
        # Publish in-memory for downstream engines
        self.source.SetProduct("correlation.json", result)
        self.source.SetProduct("findings.json", result["findings"])

    def FindingLines(self, source: ScanSource) -> list[str]:
        return [f"[{Finding.get('severity', 'info')}] {Finding.get('title', '')} {Finding.get('target', '')}"
                for Finding in source.database.AllFindings()]

    def Host(self, target: str) -> str:
        if "://" in target:
            try:
                return (urllib.parse.urlparse(target).hostname or "").lower()
            except ValueError:
                return ""
        return target.split("/")[0].split(":")[0].lower()

    def IsOpenBucket(self, finding: dict) -> bool:
        return bool(OPEN_BUCKET_RE.search(finding.get("title", "")))

    def InitialExposure(self, finding: dict) -> str:
        Host = self.Host(finding.get("target", ""))
        if Host and any(Host == Subdomain or Host.endswith("." + Subdomain) for Subdomain in self.environments):
            return "internal"
        Modules = finding.get("source_modules", [])
        if "cloud" in Modules and self.IsOpenBucket(finding):
            return "public_no_auth"
        if "vulnerabilities" in Modules or "technology" in Modules or "parsing" in Modules:
            return "public_with_auth"
        return "conditional"

    def InitialConfidence(self, finding: dict) -> str:
        # Tool hit = confirmed, heuristic = candidate
        Modules = finding.get("source_modules", [])
        Title = finding.get("title", "").lower()
        if "cloud" in Modules and self.IsOpenBucket(finding):
            return "confirmed"
        if "javascript" in Modules:
            return "confirmed"
        if "vulnerabilities" in Modules and Title.startswith("nuclei:"):
            return "confirmed"
        if "parsing" in Modules:
            return "candidate"
        if "subdomains" in Modules or finding.get("target", "") == self.workspace:
            return "candidate"
        return "probable"

    def FindPreviousWorkspace(self) -> str | None:
        # Latest earlier sibling scan of the same target
        State = self.source.State()
        Target = State.get("target", "")
        CreatedAt = State.get("created_at", "")
        if not Target:
            return None
        Mine = os.path.abspath(self.workspace)
        Parent = os.path.dirname(Mine)

        Candidates: list[tuple[str, str]] = []
        for Entry in os.listdir(Parent):
            Path = os.path.join(Parent, Entry)
            if Path == Mine or not os.path.isfile(ResolveDatabasePath(Path)):
                continue
            try:
                Sibling = ScanSource(Path)
            except Exception:
                continue
            try:
                SiblingState = Sibling.State()
            except Exception:
                continue
            finally:
                Sibling.Close()
            SiblingCreated = SiblingState.get("created_at", "")
            if SiblingState.get("target", "") == Target and SiblingCreated < CreatedAt:
                Candidates.append((SiblingCreated, Path))
        return max(Candidates)[1] if Candidates else None

    def NewFinding(self, severity: str, title: str, target: str, modules: list[str], details: str,
                   rule: str, exposure: str, confidence: str) -> dict:
        return {
            "rank":             0,
            "severity":         severity,
            "title":            title,
            "target":           target,
            "source_modules":   modules,
            "details":          details,
            "related":          [],
            "correlated_rules": [rule],
            "exposure":         exposure,
            "confidence":       confidence,
            "score":            0.0,
        }

    def Preview(self, values: list[str], limit: int = 10) -> str:
        Extra = len(values) - limit
        return ", ".join(values[:limit]) + (f" (+{Extra} more)" if Extra > 0 else "")

    def RuleSubdomainBucket(self, findings: list[dict]) -> None:
        # Short labels would match any bucket
        Labels = sorted({Subdomain.split(".")[0].lower() for Subdomain in self.source.Lines("subdomains.txt")
                         if len(Subdomain.split(".")[0]) >= 3})
        for Finding in findings:
            if "cloud" not in Finding.get("source_modules", []):
                continue
            Match = re.search(r"//([^./]+)", Finding.get("target", ""))
            if not Match or len(Match.group(1)) < 3:
                continue
            Bucket = Match.group(1).lower()
            Linked = next((Label for Label in Labels if Label in Bucket or Bucket in Label), None)
            if Linked:
                Finding["correlated_rules"].append("rule-1-subdomain-bucket")
                Finding["related"].append({"target": Linked, "module": "subdomains", "title": "Linked subdomain"})
                if self.IsOpenBucket(Finding):
                    self.RaiseExposure(Finding, "public_no_auth")
                    Finding["severity"] = "critical"

    def RuleTechnologyVulnerability(self, findings: list[dict]) -> None:
        CveByHost: dict[str, dict] = {}
        for Finding in findings:
            Host = self.Host(Finding.get("target", ""))
            if Host and "vulnerabilities" in Finding.get("source_modules", []) and self.Cves(Finding):
                CveByHost.setdefault(Host, Finding)

        for Finding in findings:
            if "technology" not in Finding.get("source_modules", []):
                continue
            Cve = CveByHost.get(self.Host(Finding.get("target", "")))
            if not Cve:
                continue
            Finding["correlated_rules"].append("rule-2-tech-vuln-cve")
            self.RaiseExposure(Finding, "public_with_auth")
            if Finding.get("severity") in ("low", "info"):
                Finding["severity"] = "high"
            Finding["related"].append({
                "target": Cve.get("target", ""),
                "module": "vulnerabilities",
                "title":  Cve.get("title", ""),
            })

    def RuleIpOverlap(self, findings: list[dict]) -> None:
        HostIps: dict[str, list[str]] = {}
        for Ip, Hosts in sorted(self.iphosts.items()):
            if len(Hosts) > 1:
                for Host in Hosts:
                    HostIps.setdefault(Host, []).append(Ip)

        for Finding in findings:
            Host = self.Host(Finding.get("target", ""))
            if Host not in HostIps:
                continue
            Ip = HostIps[Host][0]
            Peers = sorted(self.iphosts[Ip] - {Host})
            Finding["correlated_rules"].append("rule-3-ip-overlap")
            Finding["related"].append({
                "target": Ip,
                "module": "technology",
                "title":  f"Shared IP - also: {', '.join(Peers[:3])}",
            })

    def RuleTakeoverCandidates(self, findings: list[dict]) -> None:
        for Finding in findings:
            if "vulnerabilities" not in Finding.get("source_modules", []):
                continue
            if TAKEOVER_RE.search(Finding.get("title", "") + " " + Finding.get("details", "")):
                Finding["correlated_rules"].append("rule-4-takeover")
                self.RaiseExposure(Finding, "public_no_auth")
                if Finding.get("severity") not in ("critical", "high"):
                    Finding["severity"] = "high"

    def RuleAdminDefaultCredentials(self, findings: list[dict]) -> None:
        AdminHosts = {self.Host(Finding.get("target", "")) for Finding in findings
                      if "technology" in Finding.get("source_modules", [])
                      and "admin" in Finding.get("title", "").lower()} - {""}

        for Finding in findings:
            if "vulnerabilities" not in Finding.get("source_modules", []):
                continue
            if not DEFAULT_CREDENTIAL_RE.search(Finding.get("title", "") + " " + Finding.get("details", "")):
                continue
            if self.Host(Finding.get("target", "")) in AdminHosts:
                Finding["correlated_rules"].append("rule-5-admin-default-creds")
                self.RaiseExposure(Finding, "public_no_auth")
                Finding["severity"] = "critical"

    def RuleSecretsApiEndpoints(self, findings: list[dict]) -> None:
        Secret = next((Finding for Finding in findings
                       if "javascript" in Finding.get("source_modules", [])
                       and "secret" in Finding.get("title", "").lower()), None)
        if not Secret:
            return
        for Finding in findings:
            if "parsing" in Finding.get("source_modules", []) and Finding.get("title") == "API endpoint":
                Finding["correlated_rules"].append("rule-7-secrets-api")
                self.RaiseExposure(Finding, "public_no_auth")
                if Finding.get("severity") in ("low", "info"):
                    Finding["severity"] = "high"
                Finding["related"].append({
                    "target": Secret.get("target", ""),
                    "module": "javascript",
                    "title":  "JS secrets may grant access to this endpoint",
                })

    def RuleOpenBucketSensitive(self, findings: list[dict]) -> None:
        for Finding in findings:
            if "cloud" not in Finding.get("source_modules", []) or not self.IsOpenBucket(Finding):
                continue
            if SENSITIVE_BUCKET_RE.search(Finding.get("target", "")):
                Finding["correlated_rules"].append("rule-8-open-bucket-sensitive")
                self.RaiseExposure(Finding, "public_no_auth")
                Finding["severity"] = "critical"

    def RuleNonProductionExposed(self, findings: list[dict]) -> None:
        for Finding in findings:
            if "technology" not in Finding.get("source_modules", []):
                continue
            if NONPRODUCTION_RE.match(self.Host(Finding.get("target", ""))):
                Finding["correlated_rules"].append("rule-9-dev-staging-exposed")
                self.RaiseExposure(Finding, "public_no_auth")
                if Finding.get("severity") == "info":
                    Finding["severity"] = "medium"

    def RuleSaasPanels(self, findings: list[dict]) -> None:
        for Finding in findings:
            if "technology" not in Finding.get("source_modules", []):
                continue
            Blob = (Finding.get("details", "") + " " + Finding.get("title", "")).lower()
            if any(Panel in Blob for Panel in SAAS_PANELS):
                Finding["correlated_rules"].append("rule-10-saas-panel")
                self.RaiseExposure(Finding, "public_no_auth")
                if Finding.get("severity") not in ("critical", "high"):
                    Finding["severity"] = "medium"

    def RuleNonHttpsInfrastructure(self, findings: list[dict]) -> None:
        for Finding in findings:
            if "technology" not in Finding.get("source_modules", []):
                continue
            if Finding.get("target", "").startswith("http://"):
                Finding["correlated_rules"].append("rule-11-non-https")
                self.RaiseExposure(Finding, "public_with_auth")

    def TakeoverService(self, host: str) -> str:
        return next((Service for Service, Pattern in TAKEOVER_SERVICES.items() if Pattern.search(host)), "")

    def RuleTakeoverPatterns(self, findings: list[dict]) -> None:
        def IsKnown(host: str) -> bool:
            return any("takeover" in Finding.get("title", "").lower()
                       and self.Host(Finding.get("target", "")) == host
                       for Finding in findings)

        # Probable: CNAME chains from dns-resolve
        for Value, Kind, Source in self.source.database.AllAssets():
            if Kind != "cname" or not Source:
                continue
            Host, Cname = Source.lower(), Value.lower()
            Service = self.TakeoverService(Cname)
            if Service and not IsKnown(Host):
                findings.append(self.NewFinding(
                    "high", f"Subdomain takeover candidate: {Service}", Host, ["dns"],
                    f"CNAME {Cname} points to {Service} - may be claimable",
                    "rule-12-takeover-cname", "public_no_auth", "probable"))

        # Candidate: unresolved subdomain named like a claimable service
        Resolved = set(self.source.Lines("resolved.txt"))
        for Subdomain in self.source.Lines("subdomains.txt"):
            Host = Subdomain.lower()
            if Subdomain in Resolved or IsKnown(Host):
                continue
            Service = self.TakeoverService(Host)
            if Service:
                findings.append(self.NewFinding(
                    "high", f"Subdomain takeover candidate: {Service}", Subdomain, ["subdomains"],
                    f"Subdomain name suggests {Service} target; run DNS module to confirm",
                    "rule-12-takeover-pattern", "public_no_auth", "candidate"))

    def RunCrossScanRules(self, findings: list[dict]) -> None:
        PreviousWorkspace = self.FindPreviousWorkspace()
        if not PreviousWorkspace:
            return
        try:
            Previous = ScanSource(PreviousWorkspace)
        except Exception:
            return
        try:
            self.RuleNewAssets(findings, Previous)
            self.RuleRemovedAssets(findings, Previous)
            self.RuleNewFindings(findings, Previous)
        finally:
            Previous.Close()

    def RuleNewAssets(self, findings: list[dict], previous: ScanSource) -> None:
        New = sorted(set(self.source.Lines("subdomains.txt")) - set(previous.Lines("subdomains.txt")))
        if New:
            findings.append(self.NewFinding(
                "medium", f"{len(New)} new subdomains since last scan", self.workspace, ["subdomains"],
                f"New: {self.Preview(New)}", "rule-13-new-assets", "conditional", "confirmed"))

    def RuleRemovedAssets(self, findings: list[dict], previous: ScanSource) -> None:
        Gone = sorted(set(previous.Lines("subdomains.txt")) - set(self.source.Lines("subdomains.txt")))
        if Gone:
            findings.append(self.NewFinding(
                "info", f"{len(Gone)} subdomains gone since last scan", self.workspace, ["subdomains"],
                f"No longer resolving/serving: {self.Preview(Gone)}",
                "rule-14-resolved-assets", "conditional", "confirmed"))

    def RuleNewFindings(self, findings: list[dict], previous: ScanSource) -> None:
        New = sorted(set(self.FindingLines(self.source)) - set(self.FindingLines(previous)))
        if New:
            findings.append(self.NewFinding(
                "high", f"{len(New)} new findings since last scan", self.workspace, ["vulnerabilities"],
                f"New: {self.Preview(New, 1)}", "rule-15-new-vulns", "public_with_auth", "confirmed"))

    def ClassifyStep(self, finding: dict) -> str:
        Title = finding.get("title", "").lower()
        Rules = finding.get("correlated_rules", [])
        if "secret" in Title or any("secret" in Rule or "cred" in Rule for Rule in Rules):
            return "credential"
        if "bucket" in Title or self.IsOpenBucket(finding):
            return "impact"
        if "nuclei" in Title or self.Cves(finding):
            return "vulnerability"
        return "access"

    def BuildSteps(self, findings: list[dict]) -> list[dict]:
        Steps = [{
            "step":     0,
            "finding":  Finding.get("title", "finding"),
            "target":   Finding.get("target", ""),
            "type":     self.ClassifyStep(Finding),
            "severity": Finding.get("severity", "info"),
            "score":    round(Finding.get("score", 0), 1),
        } for Finding in findings[:6]]
        Steps.sort(key=lambda step: STEP_ORDER.get(step["type"], 99))
        for Number, Step in enumerate(Steps, 1):
            Step["step"] = Number
        return Steps

    def PathTitle(self, host: str, steps: list[dict]) -> str:
        Types = {Step["type"] for Step in steps}
        if "credential" in Types and "vulnerability" in Types:
            return f"Multi-stage attack path on {host}"
        if "impact" in Types and "vulnerability" in Types:
            return f"Exploitable data exposure on {host}"
        if "impact" in Types:
            return f"Data exposure path on {host}"
        if "vulnerability" in Types:
            return f"Vulnerability chain on {host}"
        return f"Correlated attack surface on {host}"

    def BuildNarrative(self, host: str, steps: list[dict]) -> str:
        Parts = [f"{STEP_VERBS.get(Step['type'], 'find')} {Step['finding'].lower()}" for Step in steps]
        if len(Parts) == 1:
            return f"An attacker targeting {host} could {Parts[0]}."
        Lead = ", then ".join(Parts[:-1])
        return f"An attacker targeting {host} could {Lead}, and ultimately {Parts[-1]}."
