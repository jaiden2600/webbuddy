import math
import re

from webbuddy.sdk import Finding, Module, http

# Name hints, not an allowlist
SESSION_HINT_RE = re.compile(r"(?i)(sess|sid|token|auth|login|user|account|jwt|remember|credential)")
MIN_LENGTH = 16
MIN_ENTROPY = 3.0


@Module(dependencies=["http-probe"], description="Analyses session cookie value length/entropy for guessability")
def SessionCookieEntropy(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Response = http.Get(Url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    RawCookie = Response.headers.get("Set-Cookie", "")
    Name, Value = ParseCookie(RawCookie)
    if not Name or not QualifiesAsSession(Name, RawCookie):
        return []

    Findings = []
    if len(Value) < MIN_LENGTH:
        Findings.append(Finding("Session identifier too short to resist guessing", Url, severity="medium",
                                module="session-cookie-entropy",
                                evidence=f"Cookie {Name!r} value length={len(Value)} (< {MIN_LENGTH})"))
    else:
        Entropy = ShannonEntropy(Value)
        if Entropy < MIN_ENTROPY:
            Findings.append(Finding("Session identifier has low entropy", Url, severity="medium",
                                    module="session-cookie-entropy",
                                    evidence=f"Cookie {Name!r}: Shannon entropy={Entropy:.2f} "
                                             f"(< {MIN_ENTROPY}) -- may be predictable"))
    return Findings


def QualifiesAsSession(name, header):
    # Name hint or HttpOnly marks a session cookie
    return bool(SESSION_HINT_RE.search(name)) or "httponly" in header.lower()


def ParseCookie(raw):
    if not raw or "=" not in raw:
        return None, None
    First = raw.split(";", 1)[0].strip()
    if "=" not in First:
        return None, None
    Name, Value = First.split("=", 1)
    return Name.strip(), Value.strip()


def ShannonEntropy(text):
    if not text:
        return 0.0
    Counts = {}
    for Character in text:
        Counts[Character] = Counts.get(Character, 0) + 1
    return -sum((Count / len(text)) * math.log2(Count / len(text)) for Count in Counts.values())
