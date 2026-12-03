import re
import time
from email.utils import parsedate_to_datetime

from webbuddy.sdk import Finding, Module, http

# Name hints, not an allowlist
SESSION_HINT_RE = re.compile(r"(?i)(sess|sid|token|auth|login|user|account|jwt|remember|credential)")
EXCESSIVE_SECONDS = 7 * 24 * 3600


@Module(dependencies=["http-probe"], description="Flags session-identifier cookies with an excessively long Max-Age/Expires")
def SessionTimeout(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    Response = http.Get(Url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    Header = Response.headers.get("Set-Cookie", "")
    Name, CookieValue = ParseCookie(Header)
    if not Name or not QualifiesAsSession(Name, Header):
        return []

    Seconds = MaxAgeSeconds(Header)
    if Seconds is not None and Seconds > EXCESSIVE_SECONDS:
        Days = Seconds / 86400
        return [Finding("Session identifier has an excessively long lifetime", Url, severity="low",
                        module="session-timeout",
                        evidence=f"Cookie {Name!r} persists for ~{Days:.1f} days -- a stolen/leaked "
                                 f"token remains usable far longer than a typical session should live")]
    return []


def MaxAgeSeconds(raw):
    MaxAgeMatch = re.search(r"(?i)max-age=(\d+)", raw)
    if MaxAgeMatch:
        return int(MaxAgeMatch.group(1))
    ExpiresMatch = re.search(r"(?i)expires=([^;]+)", raw)
    if ExpiresMatch:
        try:
            ExpiresAt = parsedate_to_datetime(ExpiresMatch.group(1).strip())
            return ExpiresAt.timestamp() - time.time()
        except Exception:
            return None
    return None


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
