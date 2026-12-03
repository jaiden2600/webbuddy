import urllib.parse

from webbuddy.sdk import Finding, Module, http

DETAILS = {
    "origin_reflected": (
        "high", "Arbitrary origin reflected in Access-Control-Allow-Origin",
        "Any origin is allowed to make credentialed requests to this host"),
    "post_domain_wildcard": (
        "high", "CORS post-domain wildcard (suffix bypass)",
        "Origin verification is flawed -- a host with this domain as a PREFIX "
        "is trusted (e.g. target.com.attacker.com)"),
    "pre_domain_wildcard": (
        "high", "CORS pre-domain wildcard (prefix bypass)",
        "Origin verification is flawed -- a host with this domain as a SUFFIX "
        "is trusted (e.g. attacker-target.com)"),
    "null_origin": (
        "high", "CORS allows 'null' origin",
        "A sandboxed iframe (which sends Origin: null) can make credentialed requests"),
    "unrecognized_underscore": (
        "high", "CORS origin check bypassed via underscore",
        "Origin verification is flawed and bypassable with an underscore (target.com_.attacker.com)"),
    "broken_parser": (
        "high", "CORS origin check bypassed via backtick",
        "Origin verification is flawed and bypassable with a backtick character"),
    "unescaped_regex": (
        "high", "CORS origin regex contains an unescaped dot",
        "The server's origin-matching regex treats '.' as a wildcard, allowing "
        "e.g. targetXcom instead of requiring a literal dot"),
    "http_downgrade": (
        "low", "CORS allows plaintext HTTP origins",
        "Cross-origin resource sharing is permitted over an unencrypted connection"),
    "wildcard_value": (
        "low", "CORS Access-Control-Allow-Origin is '*'",
        "Any origin may read the response, but browsers block credentialed "
        "requests to a wildcard ACAO by spec -- low impact unless credentials aren't required"),
    "third_party_allowed": (
        "medium", "CORS whitelists an unrelated third-party host",
        "If that host is compromised, has an XSS bug, or is a public code-hosting "
        "platform, it can be used to make credentialed requests to this host"),
}


@Module(dependencies=["http-probe"],
        description="Sends crafted Origin headers and checks for reflected/bypassed CORS misconfigurations")
def CorsCheck(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Scheme = urllib.parse.urlparse(Url).scheme
    Root = urllib.parse.urlparse(Url).hostname or ""
    if not Root:
        return []

    # No ACAO for its own origin means no dynamic CORS logic to bypass
    Baseline = Probe(Url, f"{Scheme}://{Root}", context.rate)
    if not Baseline or "access-control-allow-origin" not in Baseline:
        return []

    Tests = [
        ("origin_reflected",        f"{Scheme}://example.com"),
        ("post_domain_wildcard",    f"{Scheme}://{Root}.example.com"),
        ("pre_domain_wildcard",     f"{Scheme}://d3v{Root}"),
        ("null_origin",             "null"),
        ("unrecognized_underscore", f"{Scheme}://{Root}_.example.com"),
        ("broken_parser",           f"{Scheme}://{Root}%60.example.com"),
    ]
    if Root.count(".") > 1:
        Tests.append(("unescaped_regex", f"{Scheme}://{Root.replace('.', 'x', 1)}"))
    if Scheme == "https":  # only a "downgrade" if the site itself is HTTPS
        Tests.append(("http_downgrade", f"http://{Root}"))

    LastHeaders = Baseline
    for TestId, Origin in Tests:
        Headers = Probe(Url, Origin, context.rate)
        LastHeaders = Headers or LastHeaders
        Acao = (Headers or {}).get("access-control-allow-origin")
        if not Acao:
            continue
        if TestId == "broken_parser":
            Hit = "`.example.com" in Acao
        elif TestId == "null_origin":
            Hit = Acao == "null"
        elif TestId == "http_downgrade":
            Hit = Acao.startswith("http://")
        else:
            Hit = Acao == Origin
        if Hit:
            return [MakeFinding(TestId, Url, Headers)]

    return PassiveChecks(Url, Root, LastHeaders)


def PassiveChecks(url, root, headers):
    Acao = (headers or {}).get("access-control-allow-origin")
    if Acao == "*":
        return [MakeFinding("wildcard_value", url, headers)]
    if Acao:
        AcaoHost = urllib.parse.urlparse(Acao).hostname or Acao
        if AcaoHost and AcaoHost != root:
            return [MakeFinding("third_party_allowed", url, headers)]
    return []


def MakeFinding(testId, url, headers):
    Severity, Title, Evidence = DETAILS[testId]
    Acao = (headers or {}).get("access-control-allow-origin", "")
    Acac = (headers or {}).get("access-control-allow-credentials", "")
    Full = f"{Evidence}. Access-Control-Allow-Origin={Acao!r}"
    if Acac:
        Full += f", Access-Control-Allow-Credentials={Acac!r}"
    return Finding(Title, url, severity=Severity, module="cors-check", evidence=Full)


def Probe(url, origin, rate):
    Response = http.Get(url, headers={"Origin": origin}, timeout=10, rate=rate)
    if not Response.status:
        return None
    return {Key.lower(): Value for Key, Value in (Response.headers or {}).items()}
