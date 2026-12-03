import re

# Signal -> playbook entry; "modules" are webbuddy modules to run next
PLAYBOOK = {
    "default_creds": {
        "type": "credential_test", "priority": 1,
        "verb": "Log in with the default credentials",
        "modules": [],
        "manual_steps": ["Authenticate with the default/weak credentials",
                         "Enumerate post-auth functionality and assess blast radius"],
        "success": "Successful login confirms full access under those credentials",
    },
    "open_bucket": {
        "type": "fetch_inspect", "priority": 1,
        "verb": "Enumerate the world-readable bucket and pull its contents",
        "modules": [],
        "manual_steps": ["List the bucket objects",
                         "Download and grep for credentials, PII, backups, source"],
        "success": "Readable objects containing sensitive data confirm impact",
    },
    "exposed_file": {
        "type": "run_module", "priority": 1,
        "verb": "Reconstruct/download the exposed VCS/backup/config file",
        "modules": ["source-git-reconstruct", "information-disclosure"],
        "manual_steps": ["Pull .git/.env/backup and mine it for source and secrets"],
        "success": "Recovered source or credentials confirm the exposure's impact",
    },
    "secrets": {
        "type": "credential_test", "priority": 1,
        "verb": "Validate the leaked keys/secrets against their services",
        "modules": [],
        "manual_steps": ["Identify each key's provider",
                         "Test it for live access (read-only) to confirm validity"],
        "success": "A key that authenticates confirms a live credential leak",
    },
    "takeover": {
        "type": "exploit_confirm", "priority": 1,
        "verb": "Claim the dangling resource to confirm subdomain takeover",
        "modules": ["subdomain-takeover"],
        "manual_steps": ["Register/claim the dangling service the CNAME points to",
                         "Serve a benign marker to prove control"],
        "success": "Serving content on the subdomain confirms takeover",
    },
    "url_secret": {
        "type": "credential_test", "priority": 2,
        "verb": "Validate the credential exposed in the URL",
        "modules": [],
        "manual_steps": ["Test the exposed token/key for live access",
                         "Check where it leaks further (logs, Referer, history)"],
        "success": "A working credential confirms the exposure",
    },
    "debug_endpoint": {
        "type": "fetch_inspect", "priority": 2,
        "verb": "Hit the debug/actuator endpoints for leaked internals",
        "modules": ["information-disclosure"],
        "manual_steps": ["Request /actuator/env, /heapdump, /trace, /metrics",
                         "Grep responses for secrets, tokens, internal hosts"],
        "success": "Leaked env/heap/trace data confirms information disclosure",
    },
    "graphql": {
        "type": "run_module", "priority": 2,
        "verb": "Run GraphQL introspection and audit the schema",
        "modules": ["graphql-audit"],
        "manual_steps": ["Dump the schema via introspection",
                         "Probe mutations/queries for authz gaps"],
        "success": "A full schema dump or unauth mutation confirms exposure",
    },
    "api_docs": {
        "type": "run_module", "priority": 2,
        "verb": "Expand the documented API surface and fuzz it",
        "modules": ["api-fuzz", "detect-swagger"],
        "manual_steps": ["Parse the spec for every route + parameter",
                         "Fuzz undocumented siblings and test authz per route"],
        "success": "Reachable undocumented/privileged routes confirm exposure",
    },
    "cve": {
        "type": "exploit_confirm", "priority": 2,
        "verb": "Confirm the CVE is exploitable on the running version",
        "modules": ["cve-detection"],
        "manual_steps": ["Verify the exact running version",
                         "Find a matching PoC and confirm exploitability safely"],
        "success": "A working PoC against the version confirms the CVE",
    },
    "injection": {
        "type": "run_module", "priority": 2,
        "verb": "Fuzz the flagged parameters for injection",
        "modules": ["sql-injection", "xss-confirm", "lfi-check", "ssrf-check",
                    "command-injection-check", "open-redirect-check"],
        "manual_steps": ["Target the flagged params (and body/headers via --request)",
                         "Confirm each hit manually before reporting"],
        "success": "A confirmed injection (error/timing/reflection) proves the flaw",
    },
    "admin_panel": {
        "type": "run_module", "priority": 3,
        "verb": "Probe the admin/management interface",
        "modules": ["bypass-403", "dirscan-quickhits"],
        "manual_steps": ["Test for weak/default auth and known-CVE panels",
                         "Try 401/403 bypass tricks on protected routes"],
        "success": "Reaching protected functionality confirms broken access control",
    },
    "nonprod": {
        "type": "run_module", "priority": 3,
        "verb": "Deep-scan the exposed non-production host",
        "modules": ["information-disclosure", "dirscan-quickhits"],
        "manual_steps": ["Non-prod often has debug on and relaxed auth -- hunt those"],
        "success": "Debug features or relaxed auth on non-prod confirm the risk",
    },
    "unauth": {
        "type": "manual_review", "priority": 4,
        "verb": "Confirm the resource is reachable without authentication",
        "modules": [],
        "manual_steps": ["Request it with no session/token and verify the response"],
        "success": "A useful response with no auth confirms unauthenticated exposure",
    },
}


def TargetUrl(host: str) -> str:
    if not host:
        return ""
    return host if "://" in host else f"https://{host}"


def TargetActions(target: dict) -> list[dict]:
    # Ordered by playbook priority, modules deduped
    Url = TargetUrl(target.get("host") or "")
    Output, SeenModules = [], set()
    for Signal in sorted(target.get("signals", []), key=lambda signal: PLAYBOOK.get(signal, {}).get("priority", 9)):
        Entry = PLAYBOOK.get(Signal)
        if not Entry:
            continue
        Modules = [Module for Module in Entry["modules"] if Module not in SeenModules]
        SeenModules.update(Modules)
        Output.append({
            "signal":           Signal,
            "type":             Entry["type"],
            "verb":             Entry["verb"],
            "modules":          Modules,
            "command":          Command(Modules, Url) if Modules and Url else None,
            "manual_steps":     Entry["manual_steps"],
            "success_criteria": Entry["success"],
        })
    return Output


def Command(modules: list[str], url: str) -> str:
    return f"webbuddy run {' '.join(modules)} --target {url}"


# Per-finding keyword classifier; first match wins
FINDING_SIGNAL = [
    (re.compile(r"open cloud|world-readable bucket", re.I), "open_bucket"),
    (re.compile(r"default (login|cred|password)", re.I),    "default_creds"),
    (re.compile(r"takeover|dangling|cname", re.I),          "takeover"),
    (re.compile(r"credential in url|credential exposed in a url", re.I), "url_secret"),
    (re.compile(r"\.git|\.env|\.svn|backup|source|vcs|config file", re.I), "exposed_file"),
    (re.compile(r"secret|api[_-]?key|private key|credential|token", re.I), "secrets"),
    (re.compile(r"graphql", re.I),                          "graphql"),
    (re.compile(r"swagger|openapi|api doc|api-docs", re.I), "api_docs"),
    (re.compile(r"actuator|heapdump|debug|/env|/trace", re.I), "debug_endpoint"),
    (re.compile(r"CVE-\d{4}", re.I),                        "cve"),
    (re.compile(r"sql injection|sqli|xss|ssrf|ssti|lfi|traversal|command injection|"
                r"open redirect|idor|injection", re.I),     "injection"),
    (re.compile(r"admin|dashboard|panel|jenkins|grafana|kibana|phpmyadmin", re.I), "admin_panel"),
]


def FindingAction(finding: dict) -> dict | None:
    Blob = f"{finding.get('title') or ''} {finding.get('details') or ''}"
    for Regex, Signal in FINDING_SIGNAL:
        if Regex.search(Blob):
            Entry = PLAYBOOK[Signal]
            Url = TargetUrl(finding.get("target") or "")
            return {
                "signal":           Signal,
                "type":             Entry["type"],
                "verb":             Entry["verb"],
                "modules":          Entry["modules"],
                "command":          Command(Entry["modules"], Url) if Entry["modules"] and Url else None,
                "manual_steps":     Entry["manual_steps"],
                "success_criteria": Entry["success"],
            }
    return None
