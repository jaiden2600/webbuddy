import random
import string
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

VALID_CHARS = "ETAONRISHDLFCMUGYPWBVKJXQZ0123456789_-$~()&!#%'@^`{}"
METHODS = ["GET", "POST", "OPTIONS", "HEAD", "DEBUG", "TRACE"]
CONFIRM_ROUNDS = 2
MAX_NODES = 40
MAX_REQUESTS = 400

HIGH_EXTENSIONS = {"bak", "sql", "zip", "old", "config", "mdb", "env", "key", "dump"}


class RequestBudget:
    def __init__(self, limit):
        self.spent = 0
        self.limit = limit
        self.nodes = 0


@Module(dependencies=["http-probe"],
        description="Detects and enumerates IIS 8.3 short-filename (tilde) disclosure to recover hidden file/dir names")
def IisShortnames(target, context):
    Base = target if target.startswith("http") else f"https://{target}"
    Base = Base.rstrip("/") + "/"

    Detection = Detect(Base, context.rate)
    if not Detection:
        return []
    Method, AffirmativeStatus, Technique = Detection

    Findings = [Finding("IIS short-filename (8.3/tilde) disclosure vulnerability", Base, severity="low",
                        module="iis-shortnames",
                        evidence=f"Confirmed via repeated {Method} requests: {Technique}")]

    CharSet, ExtensionSet = SolveValidChars(Base, Method, AffirmativeStatus, context)
    if not CharSet or len(CharSet) >= len(VALID_CHARS) - 4:
        # Nearly every character "matched": hits are indistinguishable from misses
        return Findings

    Budget = RequestBudget(MAX_REQUESTS)
    StemHints = SolveRecursive(Base, Method, AffirmativeStatus, "", CharSet, ExtensionSet, Budget, context.rate, extension=False)
    StemHints = sorted({f"{StemHint}~1" for StemHint in StemHints if StemHint})[:MAX_NODES]

    Hints = []
    for Stem in StemHints:
        if Budget.spent >= Budget.limit:
            Hints.append(Stem)
            continue
        ExtensionHints = SolveRecursive(Base, Method, AffirmativeStatus, f"{Stem}.",
                                   CharSet, ExtensionSet, Budget, context.rate, extension=True)
        ExtensionHints = {ExtensionHint.rstrip(".") for ExtensionHint in ExtensionHints if ExtensionHint.rstrip(".")}
        if ExtensionHints:
            Hints += [f"{Stem}.{ExtensionHint}" for ExtensionHint in sorted(ExtensionHints)]
        else:
            Hints.append(Stem)
    Hints = sorted(set(Hints))[:MAX_NODES]

    for Hint in Hints:
        Extension = Hint.rsplit(".", 1)[-1].lower() if "." in Hint else ""
        Severity = "high" if Extension in HIGH_EXTENSIONS else "medium"
        Findings.append(Finding(f"IIS short filename discovered: {Hint}", Base, severity=Severity,
                                module="iis-shortnames",
                                evidence=f"8.3 short name enumerated via tilde-wildcard oracle: {Hint}"))
    return Findings


def Detect(base, rate):
    Random8 = "".join(random.choices(string.ascii_lowercase, k=8))
    ControlUrl = base + urllib.parse.quote(f"{Random8}*~1*", safe="") + "/a.aspx"
    TestUrl = base + urllib.parse.quote("*~1*", safe="") + "/a.aspx"

    for Method in METHODS:
        Confirmed, LastTechnique, LastStatus = 0, "", None
        for Round in range(CONFIRM_ROUNDS):
            ControlResponse = http.Request(Method, ControlUrl, timeout=10, rate=rate, redirects=False)
            TestResponse = http.Request(Method, TestUrl, timeout=10, rate=rate, redirects=False)
            if not ControlResponse.status or not TestResponse.status:
                break
            if ControlResponse.status != TestResponse.status:
                Confirmed += 1
                LastTechnique = f"{ControlResponse.status}/{TestResponse.status} HTTP status divergence"
                LastStatus = TestResponse.status
            elif ("Error Code</th><td>0x80070002" in ControlResponse.text
                  and "Error Code</th><td>0x00000000" in TestResponse.text):
                Confirmed += 1
                LastTechnique = "HTTP body error-code divergence (0x80070002 vs 0x00000000)"
                LastStatus = TestResponse.status
            else:
                break
        if Confirmed == CONFIRM_ROUNDS:
            return Method, LastStatus, LastTechnique
    return None


def SolveValidChars(base, method, affirmativeStatus, context):
    Tasks = []
    for Letter in VALID_CHARS:
        Tasks.append((Letter, "stem", f"*{Letter}*~1*"))
        Tasks.append((Letter, "ext", f"*~1*{Letter}*"))

    CharSet, ExtensionSet = [], []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 20)) as Pool:
        Futures = {Pool.submit(Probe, base, method, Payload, context.rate): (Letter, Part) for Letter, Part, Payload in Tasks}
        for Future in as_completed(Futures):
            Letter, Part = Futures[Future]
            try:
                Status = Future.result()
            except Exception:
                continue
            if Status == affirmativeStatus:
                (CharSet if Part == "stem" else ExtensionSet).append(Letter)
    return CharSet, ExtensionSet


def SolveRecursive(base, method, affirmativeStatus, prefix, charSet, extensions, budget, rate, extension):
    Hints = []
    Chars = extensions if extension else charSet
    Wildcard = "*" if extension else "*~1*"
    FoundAny = False

    for Letter in Chars:
        if budget.spent >= budget.limit or budget.nodes >= MAX_NODES:
            break
        Status = Probe(base, method, f"{prefix}{Letter}{Wildcard}", rate)
        budget.spent += 1
        if Status != affirmativeStatus:
            continue
        FoundAny = True

        NewPrefix = f"{prefix}{Letter}"
        budget.nodes += 1
        # Prefix alone may be a complete name
        ShortStatus = Probe(base, method, f"{NewPrefix}~1*", rate)
        budget.spent += 1
        if ShortStatus == affirmativeStatus:
            Hints.append(NewPrefix)

        Hints += SolveRecursive(base, method, affirmativeStatus, NewPrefix,
                                 charSet, extensions, budget, rate, extension)

    # Complete leaf; extensions surface this way since they get no "~1*" marker
    if prefix and not FoundAny:
        Hints.append(prefix)
    return Hints


def Probe(base, method, wildcardPayload, rate):
    Url = base + urllib.parse.quote(wildcardPayload, safe="") + "/a.aspx"
    Response = http.Request(method, Url, timeout=10, rate=rate, redirects=False)
    return Response.status
