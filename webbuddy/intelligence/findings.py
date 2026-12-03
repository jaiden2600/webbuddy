import re
import urllib.parse

from webbuddy.intelligence.source import AsSource

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Covered by technology detection
WEB_PORTS = {80, 443, 8080, 8443, 8000, 8888}

SERVICE_RISK: dict[str, tuple[str, str]] = {
    "redis":         ("critical", "Redis exposed - default no-auth"),
    "memcached":     ("critical", "Memcached exposed - no auth, cache dump possible"),
    "elasticsearch": ("critical", "Elasticsearch exposed - default no-auth, full data access"),
    "mongodb":       ("critical", "MongoDB exposed - default no-auth"),
    "cassandra":     ("critical", "Cassandra exposed"),
    "cql":           ("critical", "Cassandra CQL exposed"),
    "zookeeper":     ("critical", "ZooKeeper exposed - cluster metadata readable"),
    "mysql":         ("high",     "MySQL exposed to internet"),
    "postgresql":    ("high",     "PostgreSQL exposed to internet"),
    "mariadb":       ("high",     "MariaDB exposed to internet"),
    "mssql":         ("high",     "MS SQL Server exposed to internet"),
    "oracle":        ("high",     "Oracle DB exposed to internet"),
    "ftp":           ("high",     "FTP exposed - plaintext credentials"),
    "telnet":        ("high",     "Telnet exposed - plaintext session"),
    "rdp":           ("high",     "RDP exposed to internet"),
    "smb":           ("high",     "SMB exposed to internet"),
    "vnc":           ("high",     "VNC exposed - remote desktop accessible"),
    "ldap":          ("high",     "LDAP exposed - directory query possible"),
    "ldaps":         ("high",     "LDAPS exposed - directory query possible"),
    "docker":        ("high",     "Docker API exposed - container escape risk"),
    "kubernetes":    ("high",     "Kubernetes API exposed"),
    "etcd":          ("high",     "etcd exposed - cluster secrets readable"),
    "rsync":         ("medium",   "rsync exposed - may allow unauthenticated file read"),
    "nfs":           ("medium",   "NFS exposed"),
    "smtp":          ("medium",   "SMTP exposed"),
    "pop3":          ("medium",   "POP3 exposed"),
    "imap":          ("medium",   "IMAP exposed"),
    "netbios":       ("medium",   "NetBIOS exposed"),
    "snmp":          ("medium",   "SNMP exposed - can leak host/config info"),
    "ssh":           ("low",      "SSH exposed to internet"),
}

AUTHENTICATED_BY_DEFAULT = frozenset({"ssh", "smtp", "pop3", "imap", "ldap", "ldaps", "mssql",
                             "mysql", "postgresql", "mariadb", "oracle", "ftp", "rdp", "smb"})

ADMIN_KEYWORDS = (
    "admin", "login", "phpmyadmin", "wp-admin", "jenkins",
    "grafana", "kibana", "console", "dashboard", "manager",
)

URL_SECRET_RE = re.compile(
    r"^(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|"
    r"client[_-]?secret|private[_-]?key|aws[_-]?secret|password|passwd|pwd|"
    r"signature|sig|sessionid|session[_-]?id|jwt|bearer|x-api-key)$",
    re.IGNORECASE,
)
PLACEHOLDER_RE = re.compile(r"^(\{.*\}|<.*>|your[_-]|xxx+|none|null|test|example|changeme|\$\{.*\})", re.IGNORECASE)

# (regex, label, severity, action)
ENDPOINT_SIGNALS = [
    (re.compile(r"/graphql|/graphiql|/v\d+/graphql", re.I),
     "GraphQL endpoint", "medium", "Run an introspection query to dump the full schema"),
    (re.compile(r"swagger|openapi|api[-_]?docs|redoc|/v\d+/api-docs", re.I),
     "API documentation", "medium", "Parse the spec for every documented endpoint and parameter"),
    (re.compile(r"/actuator|/heapdump|/__debug|/debug/|/trace\b|/metrics\b|/env\b", re.I),
     "Debug / actuator endpoint", "high", "Check actuator/env and heapdump for leaked secrets"),
    (re.compile(r"/\.git|/\.env|/\.svn|/\.hg|/dump\.sql|/backup|/\.DS_Store|/\.aws", re.I),
     "Exposed VCS / backup / config file", "high", "Download and inspect for source and credentials"),
    (re.compile(r"/oauth|/sso|/saml|/authorize|/connect/token|/\.well-known/", re.I),
     "Auth / SSO surface", "medium", "Review OAuth/SAML flows for redirect and token flaws"),
    (re.compile(r"/upload|/import\b|/fileupload", re.I),
     "File upload / import", "medium", "Test for unrestricted upload and path traversal"),
    (re.compile(r"/admin|/internal\b|/private\b|/manage\b|/console\b", re.I),
     "Admin / internal area", "medium", "Probe for weak auth and broken access control"),
]

CLASS_SEVERITY: dict[str, str] = {
    "RCE / command injection":     "critical",
    "SSRF":                        "high",
    "SQLi":                        "high",
    "LFI / path traversal":        "high",
    "SSTI":                        "high",
    "open redirect":               "medium",
    "XSS":                         "medium",
    "IDOR / broken access control": "medium",
}

# Parameter name -> vulnerability classes it hints at
PARAMETER_CLASSES: dict[str, set] = {}


def RegisterParameters(names: tuple[str, ...], category: str) -> None:
    for Name in names:
        PARAMETER_CLASSES.setdefault(Name, set()).add(category)


RegisterParameters(("id", "select", "report", "role", "update", "query", "user", "name", "sort",
                    "where", "search", "params", "process", "row", "view", "table", "from", "sel",
                    "results", "fetch", "order", "keyword", "column", "field", "delete", "filter",
                    "number", "string"), "SQLi")
RegisterParameters(("q", "s", "search", "id", "action", "keyword", "query", "page", "keywords", "view",
                    "email", "type", "name", "url", "terms", "key", "title", "message", "comment",
                    "content"), "XSS")
RegisterParameters(("dest", "redirect", "uri", "path", "continue", "url", "window", "next", "data",
                    "reference", "site", "html", "val", "validate", "domain", "callback", "return",
                    "feed", "host", "port", "to", "out", "dir", "show", "navigation", "open", "proxy",
                    "load", "fetch"), "SSRF")
RegisterParameters(("file", "document", "folder", "root", "path", "pg", "style", "pdf", "template",
                    "doc", "page", "name", "cat", "dir", "download", "prefix", "include", "inc",
                    "locate", "content", "layout", "conf", "filename", "read"), "LFI / path traversal")
RegisterParameters(("cmd", "exec", "command", "execute", "ping", "query", "jump", "code", "reg", "do",
                    "func", "arg", "option", "load", "process", "step", "read", "function", "req",
                    "feature", "exe", "module", "payload", "run", "print", "system", "shell"),
                   "RCE / command injection")
RegisterParameters(("url", "u", "redirect", "redirect_url", "next", "dest", "destination", "redir",
                    "redirect_uri", "out", "view", "to", "image_url", "go", "return", "returnto",
                    "return_to", "checkout_url", "continue", "return_path", "forward", "goto"),
                   "open redirect")
RegisterParameters(("id", "user", "account", "number", "order", "no", "doc", "key", "email", "group",
                    "profile", "edit", "report", "uid", "userid", "user_id", "accountid", "orderid",
                    "order_id", "invoice", "docid", "doc_id", "record_id"),
                   "IDOR / broken access control")
RegisterParameters(("preview", "activity", "content", "template", "view", "name", "message"), "SSTI")


class FindingsEngine:
    def __init__(self, source):
        self.source = AsSource(source)
        self.workspace = self.source.workspace

    def Analyze(self) -> list[dict]:
        Raw: list[dict] = list(self.source.Findings())
        Raw += self.ParseTechnology()
        Raw += self.ParseAnomalies()
        Raw += self.ParseCertificateNames()
        Raw += self.ParseApiEndpoints()
        Raw += self.ParseUrlSecrets()
        Raw += self.ParseParameterSemantics()
        Raw += self.ParseInterestingEndpoints()
        Raw += self.ParseServices()
        Raw += self.ParseSubdomains()
        self.Correlate(Raw)
        return self.Rank(Raw)

    def ReadLines(self, name: str) -> list[str]:
        return self.source.Lines(name)

    def Host(self, target: str) -> str:
        if "://" in target:
            return (urllib.parse.urlparse(target).hostname or "").lower()
        return target.split("/")[0].split(":")[0].lower()

    def AsList(self, value) -> list:
        if value is None:
            return []
        return value if isinstance(value, list) else [value]

    def ParseTechnology(self) -> list[dict]:
        Lines = self.ReadLines("technology.txt")
        Findings = []
        for Line in Lines:
            Lower = Line.lower()
            UrlMatch = re.search(r"https?://\S+", Line)
            Target = UrlMatch.group(0) if UrlMatch else (Line.split()[0] if Line.split() else Line)
            if any(Keyword in Lower for Keyword in ADMIN_KEYWORDS):
                Findings.append({
                    "severity":       "medium",
                    "title":          "Exposed admin/login panel",
                    "target":         Target,
                    "source_modules": ["technology"],
                    "details":        Line[:200],
                    "related":        [],
                })
        if Lines:
            Findings.append({
                "severity":       "info",
                "title":          f"{len(Lines)} live hosts detected",
                "target":         self.workspace,
                "source_modules": ["technology"],
                "details":        f"{len(Lines)} hosts from technology detection",
                "related":        [],
            })
        return Findings

    def ParseApiEndpoints(self) -> list[dict]:
        return [{
            "severity":       "low",
            "title":          "API endpoint",
            "target":         Url,
            "source_modules": ["parsing"],
            "details":        "Endpoint matches API path pattern",
            "related":        [],
        } for Url in self.ReadLines("api_endpoints.txt")]

    def ParseInterestingEndpoints(self) -> list[dict]:
        Urls = self.ReadLines("endpoints.txt") + self.ReadLines("api_endpoints.txt")
        Groups: dict[tuple, dict] = {}
        for Url in Urls:
            Host = self.Host(Url)
            for Regex, Label, Severity, Action in ENDPOINT_SIGNALS:
                if Regex.search(Url):
                    Group = Groups.setdefault((Host, Label), {"severity": Severity, "action": Action, "urls": []})
                    if len(Group["urls"]) < 5 and Url not in Group["urls"]:
                        Group["urls"].append(Url)

        Findings = []
        for (Host, Label), Group in Groups.items():
            Examples = "; ".join(Group["urls"][:3])
            Findings.append({
                "severity":       Group["severity"],
                "title":          Label,
                "target":         Group["urls"][0],
                "source_modules": ["parsing"],
                "details":        f"{Host}: {Label} found - {Group['action']}. Examples: {Examples}",
                "related":        [],
                "confidence":     "probable",
            })
        return Findings

    def ParseAnomalies(self) -> list[dict]:
        Records = self.source.Jsonl("technology.json")
        Live = [Record for Record in Records if isinstance(Record.get("status_code"), int)]
        if len(Live) < 8:
            return []

        Clusters: dict[tuple, list[dict]] = {}
        for Record in Live:
            Key = (Record.get("status_code"), (Record.get("title") or "").strip().lower())
            Clusters.setdefault(Key, []).append(Record)

        Dominant = max(Clusters.values(), key=len)
        # Needs a dominant look-alike cluster
        if len(Dominant) < 0.4 * len(Live):
            return []

        Findings = []
        for Group in Clusters.values():
            if len(Group) != 1 or Group is Dominant:
                continue
            Record = Group[0]
            Title = (Record.get("title") or "").strip()
            Findings.append({
                "severity":       "low",
                "title":          "Distinctive host (stands out from look-alikes)",
                "target":         Record.get("url", ""),
                "source_modules": ["technology"],
                "details":        f"Responds [{Record.get('status_code')}] \"{Title or 'no title'}\" "
                                  f"while {len(Dominant)} other hosts share one response - often a forgotten app",
                "related":        [],
                "confidence":     "candidate",
            })
        return Findings[:15]

    def ParseCertificateNames(self) -> list[dict]:
        Records = self.source.Jsonl("technology.json")
        if not Records:
            return []
        Known = {Subdomain.lower() for Subdomain in self.ReadLines("subdomains.txt")}
        Apex = self.TargetApex()
        New: set = set()
        for Record in Records:
            Tls = Record.get("tls") or {}
            Names = self.AsList(Tls.get("subject_an")) + self.AsList(Tls.get("subject_cn"))
            for Name in Names:
                Name = str(Name).lstrip("*.").strip().lower()
                if not Name or Name in Known or "*" in Name:
                    continue
                if Apex and not (Name == Apex or Name.endswith("." + Apex)):
                    continue
                New.add(Name)
        if not New:
            return []
        Sorted = sorted(New)
        Preview = ", ".join(Sorted[:15]) + (f" (+{len(Sorted) - 15} more)" if len(Sorted) > 15 else "")
        return [{
            "severity":       "info",
            "title":          f"{len(Sorted)} new hostnames from TLS certificates",
            "target":         self.workspace,
            "source_modules": ["technology"],
            "details":        f"In-scope hosts seen in cert SANs but not yet scanned: {Preview}",
            "related":        [],
            "confidence":     "confirmed",
        }]

    def TargetApex(self) -> str:
        State = self.source.Json("state.json") or {}
        Target = str(State.get("target") or "").strip().lower()
        if "://" in Target:
            Target = urllib.parse.urlparse(Target).hostname or ""
        return Target.split("/")[0].split(":")[0]

    def ParameterUrls(self) -> list[str]:
        Urls = self.ReadLines("parameters.txt")
        if not Urls:
            Urls = [Url for Url in self.ReadLines("endpoints.txt") if "?" in Url]
        return Urls

    def ParseUrlSecrets(self) -> list[dict]:
        Findings = []
        Seen: set = set()
        for Url in self.ParameterUrls():
            try:
                Pairs = urllib.parse.parse_qsl(urllib.parse.urlparse(Url).query)
            except ValueError:
                continue
            for Name, Value in Pairs:
                if not URL_SECRET_RE.match(Name) or len(Value) < 4 or PLACEHOLDER_RE.match(Value):
                    continue
                Key = (self.Host(Url), Name.lower())
                if Key in Seen:
                    continue
                Seen.add(Key)
                Findings.append({
                    "severity":       "high",
                    "title":          f"Credential in URL: {Name}",
                    "target":         Url,
                    "source_modules": ["parsing"],
                    "details":        f"Query parameter '{Name}' carries a value in a discovered URL "
                                      f"(credentials in URLs leak via logs, referrers, and history)",
                    "related":        [],
                    "confidence":     "candidate",
                })
        return Findings

    def ParseParameterSemantics(self) -> list[dict]:
        # Parameter names -> vulnerability classes, grouped per host+class
        Groups: dict[tuple, dict] = {}
        for Url in self.ParameterUrls():
            Host = self.Host(Url)
            if not Host:
                continue
            try:
                Names = urllib.parse.parse_qs(urllib.parse.urlparse(Url).query, keep_blank_values=True).keys()
            except ValueError:
                continue
            for Name in Names:
                for Category in PARAMETER_CLASSES.get(Name.lower(), ()):
                    Group = Groups.setdefault((Host, Category), {"names": set(), "url": Url})
                    Group["names"].add(Name.lower())

        Findings = []
        for (Host, Category), Group in Groups.items():
            Names = ", ".join(sorted(Group["names"]))
            Findings.append({
                "severity":       CLASS_SEVERITY.get(Category, "low"),
                "title":          f"Parameter hints at {Category}",
                "target":         Group["url"],
                "source_modules": ["parsing"],
                "details":        f"{Host}: parameter(s) {Names} look testable for {Category}",
                "related":        [],
                "confidence":     "candidate",
            })
        return Findings

    def ParseServices(self) -> list[dict]:
        # Service asset format: host:port<TAB>protocol<TAB>version
        Findings = []
        for Line in self.ReadLines("services.txt"):
            Parts = Line.split("\t")
            Target = Parts[0].strip()
            Protocol = Parts[1].strip().lower() if len(Parts) > 1 else ""
            Version = Parts[2].strip() if len(Parts) > 2 else ""
            try:
                Port = int(Target.rsplit(":", 1)[-1])
            except ValueError:
                Port = 0
            Finding = self.ServiceFinding(Target, Protocol, Port, Version)
            if Finding:
                Findings.append(Finding)
        return Findings

    def ServiceFinding(self, target: str, protocol: str, port: int, version: str) -> dict | None:
        if protocol in ("http", "https") and port in WEB_PORTS:
            return None
        if not protocol or protocol == "unknown":
            return None

        Severity, Reason = SERVICE_RISK.get(protocol, ("info", f"{protocol} service exposed"))
        return {
            "severity":       Severity,
            "title":          f"Exposed network service: {protocol}",
            "target":         target,
            "source_modules": ["ports"],
            "details":        f"{Reason} ({version})" if version else Reason,
            "related":        [],
            "confidence":     "confirmed",
            "exposure":       "public_with_auth" if protocol in AUTHENTICATED_BY_DEFAULT else "public_no_auth",
        }

    def ParseSubdomains(self) -> list[dict]:
        Lines = self.ReadLines("subdomains.txt")
        if not Lines:
            return []
        return [{
            "severity":       "info",
            "title":          f"{len(Lines)} subdomains discovered",
            "target":         self.workspace,
            "source_modules": ["subdomains"],
            "details":        f"Unique subdomain count: {len(Lines)}",
            "related":        [],
        }]

    def Correlate(self, findings: list[dict]) -> None:
        # Link vulnerabilities to admin panels on the same host
        AdminByHost: dict[str, list[dict]] = {}
        for Finding in findings:
            if "technology" in Finding["source_modules"] and Finding["title"] == "Exposed admin/login panel":
                AdminByHost.setdefault(self.Host(Finding["target"]), []).append(Finding)

        for Finding in findings:
            if "vulnerabilities" not in Finding["source_modules"]:
                continue
            for AdminFinding in AdminByHost.get(self.Host(Finding["target"]), []):
                Reference = {"target": AdminFinding["target"], "module": "technology", "title": AdminFinding["title"]}
                if Reference not in Finding["related"]:
                    Finding["related"].append(Reference)

    def Rank(self, findings: list[dict]) -> list[dict]:
        Sorted = sorted(
            findings,
            key=lambda finding: (SEVERITY_ORDER.get(str(finding["severity"]).lower(), 99), str(finding["target"])),
        )
        for Index, Finding in enumerate(Sorted):
            Finding["rank"] = Index + 1
        return Sorted
