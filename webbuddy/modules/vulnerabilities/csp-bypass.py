from webbuddy.sdk import Finding, Module

# Hosts with JSONP or old libraries that defeat allowlists trusting them
JSONP_BYPASS_DOMAINS = {
    "www.google.com":        "Google JSONP/reCAPTCHA callback endpoints",
    "accounts.google.com":   "Google OAuth JSONP-style callback endpoints",
    "ajax.googleapis.com":   "hosts old jQuery/AngularJS versions with known sandbox-escape gadgets",
    "www.googleapis.com":    "JSONP-callback-capable API endpoints",
    "connect.facebook.net":  "Facebook SDK JSONP-style callback endpoints",
    "platform.twitter.com":  "Twitter widget JSONP-style callback endpoints",
    "cdnjs.cloudflare.com":  "hosts arbitrary old library versions with known gadgets (e.g. AngularJS sandbox escape)",
    "www.youtube.com":       "postMessage/JSONP-capable embed endpoints",
}


@Module(dependencies=["http-probe"],
        description="Analyses Content-Security-Policy headers for directive gaps and known allowlist-bypass domains")
def CspBypass(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Response = context.CachedGet(Url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    Csp = Header(Response.headers, "content-security-policy")
    if not Csp:
        return []

    Directives = Parse(Csp)
    Findings = []

    ScriptSource = Directives.get("script-src") or Directives.get("default-src") or []
    if "'unsafe-inline'" in ScriptSource:
        Findings.append(MakeFinding(Url, "CSP allows 'unsafe-inline' scripts", "medium",
                                 "script-src/default-src includes 'unsafe-inline' - inline <script> and "
                                 "on* handlers execute regardless of any XSS filtering"))
    if "'unsafe-eval'" in ScriptSource:
        Findings.append(MakeFinding(Url, "CSP allows 'unsafe-eval'", "medium",
                                 "script-src/default-src includes 'unsafe-eval' - eval()/Function()/setTimeout(string) "
                                 "sinks remain exploitable"))
    if "*" in ScriptSource:
        Findings.append(MakeFinding(Url, "CSP script-src allows wildcard '*'", "high",
                                 "Any origin can serve executable script - equivalent to no script restriction"))
    else:
        SchemeWild = [Token for Token in ScriptSource if Token in ("http:", "https:")]
        if SchemeWild:
            Findings.append(MakeFinding(Url, "CSP script-src allows scheme-wildcard source", "medium",
                                     f"{SchemeWild[0]} permits script from any {SchemeWild[0][:-1]} origin"))

    for Source in ScriptSource:
        Domain = Source.split("://", 1)[-1].strip("*.").rstrip("/")
        if Domain in JSONP_BYPASS_DOMAINS:
            Findings.append(MakeFinding(Url, f"CSP script-src trusts known bypass domain: {Domain}", "medium",
                                     f"{Domain} {JSONP_BYPASS_DOMAINS[Domain]} - can be abused to execute "
                                     f"attacker script within the allowed origin"))

    if "object-src" not in Directives and "default-src" not in Directives:
        Findings.append(MakeFinding(Url, "CSP has no object-src or default-src restriction", "low",
                                 "Plugin content (Flash/PDF-based script execution) is unrestricted"))
    if "base-uri" not in Directives:
        Findings.append(MakeFinding(Url, "CSP has no base-uri restriction", "medium",
                                 "A <base> tag injection can hijack all relative script/resource URLs, "
                                 "bypassing an otherwise-strict script-src"))

    return Findings


def MakeFinding(url, title, severity, evidence):
    return Finding(title, url, severity=severity, module="csp-bypass", evidence=evidence)


def Header(headers, name):
    for HeaderName, HeaderValue in (headers or {}).items():
        if HeaderName.lower() == name:
            return HeaderValue
    return None


def Parse(csp):
    Directives = {}
    for Part in csp.split(";"):
        Tokens = Part.strip().split()
        if not Tokens:
            continue
        Directives[Tokens[0].lower()] = Tokens[1:]
    return Directives
