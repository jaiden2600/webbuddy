import base64
import json
import re

from webbuddy.sdk import Finding, Module, Option, http

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{0,}")


@Module(dependencies=["http-probe"],
        description="Discovers JWTs on the host and tests alg=none bypass (weak-secret cracking: see jwt-crack)",
        options=[Option("target", "Test only this URL instead of the discovered host"),
                Option("file", "File of URLs to test, one per line")])
def JwtCheck(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    return CheckUrl(Url, context)


def CheckUrl(url, context):
    Response = http.Get(url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    Token = FindToken(Response)
    if not Token:
        return []

    try:
        Header = B64Json(Token.split(".")[0])
        Payload = B64Json(Token.split(".")[1])
    except Exception:
        return []

    Findings = []
    Alg = (Header.get("alg") or "").upper()
    Findings.append(Finding("JWT discovered", url, severity="info", module="jwt-check",
                            evidence=f"alg={Alg}, claims={list(Payload.keys())}"))

    if Header.get("kid"):
        Findings.append(Finding("JWT 'kid' header present", url, severity="low", module="jwt-check",
                                evidence=f"kid={Header['kid']!r} - if used to locate a key file/DB row "
                                         f"unsanitised, may allow path traversal or SQLi"))

    NoneHit = TryNoneAlg(url, Header, Payload, context)
    if NoneHit:
        Findings.append(Finding("JWT 'alg: none' accepted", url, severity="critical", module="jwt-check",
                                evidence="Server returned the same success status for a token with "
                                         "alg=none and an empty signature - signature verification "
                                         "may not be enforced"))
    return Findings


def FindToken(response):
    for Source in (response.headers.get("Set-Cookie", ""), response.headers.get("Authorization", ""), response.text[:20000]):
        Match = JWT_RE.search(Source or "")
        if Match:
            return Match.group(0)
    return None


def B64Json(segment):
    Padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(Padded))


def B64UrlEncode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def TryNoneAlg(url, header, payload, context):
    NoneHeader = dict(header)
    NoneHeader["alg"] = "none"
    NoneToken = (B64UrlEncode(json.dumps(NoneHeader).encode())
                + "." + B64UrlEncode(json.dumps(payload).encode()) + ".")

    Baseline = http.Get(url, timeout=10, rate=context.rate)
    Mutated = http.Get(url, headers={"Authorization": f"Bearer {NoneToken}",
                                      "Cookie": f"token={NoneToken}"}, timeout=10, rate=context.rate)
    # Success status for a mutated token; confirm manually
    return Mutated.status and Mutated.status < 400 and Mutated.status == Baseline.status
