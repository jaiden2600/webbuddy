import re

from webbuddy.sdk import Finding, Module, http

# Name hints, not an allowlist
SESSION_HINT_RE = re.compile(r"(?i)(sess|sid|token|auth|login|user|account|jwt|remember|credential)")
SAMPLES = 5


@Module(dependencies=["http-probe"], description="Collects multiple session tokens and checks for sequential/predictable patterns")
def SessionPrediction(target, context):
    Url = target if target.startswith("http") else f"https://{target}"

    Name = None
    Values = []
    for Sample in range(SAMPLES):
        Response = http.Get(Url, timeout=10, rate=context.rate)
        if not Response.status:
            continue
        RawCookie = Response.headers.get("Set-Cookie", "")
        CookieName, Token = ParseCookie(RawCookie)
        if not CookieName or not QualifiesAsSession(CookieName, RawCookie):
            return []
        Name = CookieName
        Values.append(Token)

    if len(Values) < 3 or len(set(Values)) < 2:
        return []

    if all(Token.isdigit() for Token in Values):
        Nums = [int(Token) for Token in Values]
        Diffs = [Nums[Index + 1] - Nums[Index] for Index in range(len(Nums) - 1)]
        if len(set(Diffs)) == 1 and Diffs[0] != 0:
            return [Finding("Sequential session identifier", Url, severity="critical",
                            module="session-prediction",
                            evidence=f"Cookie {Name!r} incremented by a constant step ({Diffs[0]}) "
                                     f"across {len(Values)} requests: {Values}")]

    PrefixLength = CommonPrefixLength(Values)
    MinLength = min(len(Token) for Token in Values)
    if MinLength > 0 and PrefixLength / MinLength > 0.6:
        return [Finding("Session identifiers share a long common prefix", Url, severity="medium",
                        module="session-prediction",
                        evidence=f"Cookie {Name!r}: {PrefixLength}/{MinLength} characters identical across "
                                 f"{len(Values)} samples -- effective randomness is lower than the "
                                 f"token length suggests")]
    return []


def QualifiesAsSession(name, header):
    # Name hint or HttpOnly marks a session cookie
    return bool(SESSION_HINT_RE.search(name)) or "httponly" in header.lower()


def CommonPrefixLength(values):
    Shortest = min(values, key=len)
    for Index, Character in enumerate(Shortest):
        if any(Token[Index] != Character for Token in values):
            return Index
    return len(Shortest)


def ParseCookie(raw):
    if not raw or "=" not in raw:
        return None, None
    First = raw.split(";", 1)[0].strip()
    if "=" not in First:
        return None, None
    Name, Value = First.split("=", 1)
    return Name.strip(), Value.strip()
