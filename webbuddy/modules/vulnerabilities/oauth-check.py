import math
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

WELL_KNOWN = ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]
EVIL_REDIRECT = "https://attacker-controlled.example.invalid/callback"


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Analyses OAuth/OIDC authorize URLs for missing state/PKCE, weak state, secret leaks",
        options=[Option("target", "Analyse only this authorize URL, bypassing discovery"),
                Option("file", "File of authorize URLs to analyse, one per line")])
def OauthCheck(target, context):
    Findings = []
    for Url in AuthorizeUrls(context, target):
        Findings += AnalyzeAuthorizeUrl(Url)
        Findings += ProbeOpenRedirect(Url, context.rate)

    Findings += ProbeWellKnown(target, context.rate)
    return Findings


def AuthorizeUrls(context, host):
    # If host itself looks like an authorize URL, test it directly too
    Seen, Out = set(), []
    Candidates = context.Assets(kind="url", source=host) + context.Assets(kind="parameter", source=host)
    if "?" in host:
        Candidates = [host] + Candidates
    for Link in Candidates:
        Query = urllib.parse.parse_qs(urllib.parse.urlparse(Link).query)
        if ("response_type" in Query or "client_id" in Query) and Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out


def AnalyzeAuthorizeUrl(url):
    Findings = []
    Query = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)

    ResponseType = (Query.get("response_type", [""])[0]).lower()
    State = Query.get("state", [""])[0]
    Challenge = Query.get("code_challenge", [""])[0]
    ChallengeMth = (Query.get("code_challenge_method", [""])[0]).lower()

    if "token" in ResponseType.split():
        Findings.append(Finding("OAuth implicit flow in use (response_type=token)", url, severity="medium",
                                module="oauth-check",
                                evidence="Implicit flow returns tokens directly in the URL fragment; "
                                         "deprecated in favour of authorization code + PKCE"))

    if ResponseType == "code" and not Challenge:
        Findings.append(Finding("OAuth authorization code flow without PKCE", url, severity="medium",
                                module="oauth-check",
                                evidence="No code_challenge parameter - vulnerable to authorization "
                                         "code interception, especially for public/mobile clients"))
    elif Challenge and ChallengeMth == "plain":
        Findings.append(Finding("OAuth PKCE downgraded to plaintext", url, severity="medium",
                                module="oauth-check",
                                evidence="code_challenge_method=plain provides no protection over a bare "
                                         "code_verifier; should be S256"))

    if not State:
        Findings.append(Finding("OAuth authorization request without state parameter", url, severity="medium",
                                module="oauth-check",
                                evidence="Missing state parameter - the flow is vulnerable to CSRF "
                                         "(login/account-linking forgery)"))
    elif Entropy(State) < 2.5 or len(State) < 8:
        Findings.append(Finding("OAuth state parameter has low entropy", url, severity="low",
                                module="oauth-check",
                                evidence=f"state={State!r} (len={len(State)}) is short/predictable - "
                                         f"may be guessable, weakening CSRF protection"))

    if "client_secret" in Query:
        Findings.append(Finding("OAuth client_secret exposed in URL", url, severity="high",
                                module="oauth-check",
                                evidence="client_secret in a URL leaks via browser history, proxy logs, "
                                         "and the Referer header"))

    if "request_uri" in Query:
        Findings.append(Finding("OAuth request_uri parameter present", url, severity="medium",
                                module="oauth-check",
                                evidence="If the authorization server fetches request_uri server-side "
                                         "without an allow-list, this is an SSRF vector"))
    return Findings


def ProbeOpenRedirect(url, rate):
    Parsed = urllib.parse.urlparse(url)
    Query = urllib.parse.parse_qs(Parsed.query)
    if "redirect_uri" not in Query:
        return []
    Mutated = {Key: Values[:] for Key, Values in Query.items()}
    Mutated["redirect_uri"] = [EVIL_REDIRECT]
    Probe = urllib.parse.urlunparse(Parsed._replace(query=urllib.parse.urlencode(Mutated, doseq=True)))
    Response = http.Get(Probe, timeout=8, rate=rate, redirects=False)
    Location = (Response.headers or {}).get("Location", "")
    if Response.status in (301, 302, 303, 307, 308) and EVIL_REDIRECT.split("/")[2] in Location:
        return [Finding("OAuth open redirect via redirect_uri", url, severity="high", module="oauth-check",
                        evidence=f"Server redirected to attacker-controlled {EVIL_REDIRECT} "
                                 f"without validating redirect_uri against a registered allow-list")]
    return []


def ProbeWellKnown(host, rate):
    Base = host if host.startswith("http") else f"https://{host}"
    Findings = []
    for Path in WELL_KNOWN:
        Response = http.Get(Base.rstrip("/") + Path, timeout=8, rate=rate)
        if Response.status == 200 and '"authorization_endpoint"' in Response.text:
            Findings.append(Finding(f"OAuth/OIDC configuration exposed at {Path}", Base + Path, severity="info",
                                    module="oauth-check",
                                    evidence="Discovery document is public (expected for OIDC, but review "
                                             "for internal endpoint/scope disclosure)"))
    return Findings


def Entropy(text):
    if not text:
        return 0.0
    Counts = {}
    for Character in text:
        Counts[Character] = Counts.get(Character, 0) + 1
    return -sum((Count / len(text)) * math.log2(Count / len(text)) for Count in Counts.values())
