from webbuddy.sdk import Finding, Module, http

CANDIDATE_NAMES = ["PHPSESSID", "JSESSIONID", "session", "sid", "connect.sid"]
FIXED_VALUE = "ps0000000000000000000000fix1"


@Module(dependencies=["http-probe"],
        description="Tests whether the server accepts and echoes back an attacker-chosen session cookie value")
def SessionFixation(target, context):
    Url = target if target.startswith("http") else f"https://{target}"

    for Name in CANDIDATE_NAMES:
        Response = http.Get(Url, headers={"Cookie": f"{Name}={FIXED_VALUE}"}, timeout=10, rate=context.rate)
        if not Response.status:
            continue
        ResponseName, ResponseValue = ParseCookie(Response.headers.get("Set-Cookie", ""))
        if ResponseName == Name and ResponseValue == FIXED_VALUE:
            return [Finding("Server accepts attacker-supplied session identifier", Url, severity="medium",
                            module="session-fixation",
                            evidence=f"Sent Cookie: {Name}={FIXED_VALUE}; response Set-Cookie echoed the "
                                     f"exact same value back instead of issuing a new one -- a "
                                     f"prerequisite for session fixation (full exploit also requires "
                                     f"the victim to authenticate while holding this pre-set cookie)")]
    return []


def ParseCookie(raw):
    if not raw or "=" not in raw:
        return None, None
    First = raw.split(";", 1)[0].strip()
    if "=" not in First:
        return None, None
    Name, Value = First.split("=", 1)
    return Name.strip(), Value.strip()
