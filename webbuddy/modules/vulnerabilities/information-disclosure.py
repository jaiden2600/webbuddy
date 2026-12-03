import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, wordlist

# Default path lists, merged + deduped unless --wordlist overrides them
WORDLISTS = [
    ("quickhits.txt",
     "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/quickhits.txt"),
    ("leaky-paths.txt",
     "https://raw.githubusercontent.com/ayoubfathi/leaky-paths/refs/heads/main/leaky-paths.txt"),
]
MAX_PATHS = 5000
MAX_SCAN = 200_000  # bytes of body scanned per response

# (regex, label, severity), most severe first
SIGNATURES = [
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "private key", "critical"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID", "high"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key", "high"),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"), "GitHub token", "high"),
    (re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), "Slack token", "high"),
    (re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb|redis|amqp)://[^\s:@/]+:[^\s:@/]+@"),
     "database connection string with credentials", "high"),
    (re.compile(r"(?im)^\s*[\w.\-]*(?:password|passwd|secret|api[_-]?key|access[_-]?key|"
                r"private[_-]?key|auth[_-]?token|token)\s*[=:]\s*[\"']?[^\s\"'<>#]{6,}"),
     "hardcoded credential", "high"),
    (re.compile(r"Traceback \(most recent call last\)|Fatal error:|<b>Warning</b>:|"
                r"Uncaught \w*(?:Error|Exception)|at [\w.$]+\([\w]+\.java:\d+\)|ORA-\d{5}|"
                r"SQLSTATE\[|You have an error in your SQL syntax"),
     "stack trace / server error", "medium"),
    (re.compile(r"<title>phpinfo\(\)|>PHP Version<"), "phpinfo() output", "medium"),
    (re.compile(r"<title>Index of /|<h1>Index of /|Directory Listing (?:For|Denied)"),
     "directory listing", "medium"),
    (re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
     "internal IP address", "low"),
]

# Flag these even without a body signature
SENSITIVE_NAME = re.compile(
    r"(?i)(\.env\b|/\.git|/\.svn|\.htpasswd|\.htaccess|id_rsa|\.pem$|\.ppk$|\.key$|\.bak$|"
    r"\.old$|\.swp$|\.sql$|\.sqlite$|\.db$|backup|dump|wp-config|web\.config|config\.php|"
    r"config\.inc|settings\.py|application\.(?:properties|yml)|/\.aws|credentials|\.npmrc|"
    r"\.dockercfg|\.log$)")


@Module(dependencies=["http-probe"],
        description="Fuzzes quickhits + leaky-paths wordlists and scans responses for leaked secrets, stack traces and internal info",
        options=[Option("wordlist", "Path to a wordlist of sensitive paths (overrides the default quickhits + leaky-paths merge)")])
def InformationDisclosure(target, context):
    Paths = ResolvePaths(context)
    if not Paths:
        context.Log("information-disclosure: no wordlist (pass --wordlist or allow network fetch)")
        return []

    Base = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    Baseline = SoftNotFound(Base, context.rate)

    Findings, Seen = [], set()
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 25)) as Pool:
        Futures = {Pool.submit(Probe, f"{Base}/{Path.lstrip('/')}", Baseline, context.rate): Path for Path in Paths}
        for Future in as_completed(Futures):
            try:
                Url, Body = Future.result()
            except Exception:
                continue
            if not Url:
                continue
            Hits = Classify(Body)
            if Hits:
                for Label, HitSeverity, Snippet in Hits:
                    Key = (Url, Label)
                    if Key in Seen:
                        continue
                    Seen.add(Key)
                    Findings.append(Finding(f"Information disclosure ({Label}): {Url}", Url, severity=HitSeverity,
                                            module="information-disclosure",
                                            evidence=f"{Label} leaked at {Url} -- e.g. {Snippet}"))
            elif SENSITIVE_NAME.search(Url) and Url not in Seen:
                Seen.add(Url)
                Findings.append(Finding(f"Exposed sensitive file: {Url}", Url, severity="medium",
                                        module="information-disclosure",
                                        evidence=f"Sensitive path returned real content ({len(Body)} bytes)"))
    return Findings


def ResolvePaths(context):
    Custom = context.Option("wordlist")
    if Custom:
        return LoadPaths(Custom)[:MAX_PATHS]

    Merged = []
    for Name, Url in WORDLISTS:
        Wordlist = wordlist.Fetch(Url, Name)
        if Wordlist:
            Merged += LoadPaths(Wordlist)
    return list(dict.fromkeys(Merged))[:MAX_PATHS]


def LoadPaths(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as File:
            return [Path for Path in (Line.strip() for Line in File) if Path and not Path.startswith("#")]
    except OSError:
        return []


def SoftNotFound(base, rate):
    # Catch-all body for a bogus path, None on a real 404
    Response = http.Get(f"{base}/webbuddy-nonexistent-c1d9f7a3.txt", timeout=10, rate=rate)
    return Response.text if Response.status == 200 else None


def Probe(url, baselineBody, rate):
    Response = http.Get(url, timeout=10, rate=rate)
    if Response.status != 200 or not Response.text:
        return None, None
    if baselineBody is not None and IsSoft404(Response.text, baselineBody):
        return None, None
    return url, Response.text


def IsSoft404(body, baseline):
    if body == baseline:
        return True
    Longer = max(len(body), len(baseline), 1)
    return abs(len(body) - len(baseline)) / Longer < 0.05  # near-identical catch-all page


def Classify(body):
    Scan = body[:MAX_SCAN]
    Hits = []
    for Regex, Label, Severity in SIGNATURES:
        Match = Regex.search(Scan)
        if Match:
            Snippet = Match.group(0)[:80].replace("\n", " ")
            Hits.append((Label, Severity, Snippet))
    return Hits
