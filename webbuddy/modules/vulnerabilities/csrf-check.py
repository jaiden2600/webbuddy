import math
from html.parser import HTMLParser

from webbuddy.sdk import Finding, Module, Option, http

TOKEN_NAMES = (
    "csrfname", "csrftoken", "csrf_token", "anticsrf", "__requestverificationtoken",
    "verificationtoken", "form_build_id", "nonce", "authenticity_token", "csrf_param",
    "transientkey", "csrf", "anticsurf", "yii_csrf_token", "csrfmiddlewaretoken",
    "_csrf", "_token",
)
MIN_LENGTH = 6
MIN_ENTROPY = 3.0


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        Attributes = {Key: Value or "" for Key, Value in attrs}
        if tag == "form":
            self.current = {"action": Attributes.get("action", ""),
                            "method": (Attributes.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self.current)
        elif tag == "input" and self.current is not None:
            self.current["inputs"].append((Attributes.get("name", ""), Attributes.get("value", "")))

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


@Module(dependencies=["http-probe"],
        description="Checks POST forms for anti-CSRF tokens (presence, length, entropy)",
        options=[Option("target", "Test only this URL instead of the discovered host"),
                Option("file", "File of URLs to test, one per line")])
def CsrfCheck(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    return CheckUrl(Url, context)


def CheckUrl(url, context):
    Response = http.Get(url, timeout=10, rate=context.rate)
    if not Response.status or Response.status >= 400:
        return []
    return CheckForms(url, Response.text)


def CheckForms(url, html):
    Parser = FormParser()
    try:
        Parser.feed(html)
    except Exception:
        return []

    Findings = []
    for Form in Parser.forms:
        if Form["method"] != "post":
            continue  # state-changing risk is primarily POST forms
        Token = None
        for Name, Value in Form["inputs"]:
            if any(TokenName in Name.lower() for TokenName in TOKEN_NAMES):
                Token = Value
                break

        FormKey = f"{Form['action']}|{','.join(sorted(Name for Name, Value in Form['inputs'] if Name))}"
        if Token is None:
            Findings.append(Finding("Form submitted without anti-CSRF token", url, severity="medium",
                                    module="csrf-check", key=FormKey,
                                    evidence=f"POST form (action={Form['action']!r}) has no recognisable "
                                             f"anti-CSRF token field"))
            continue

        if len(Token) < MIN_LENGTH:
            Findings.append(Finding("Anti-CSRF token too short to resist guessing", url, severity="medium",
                                    module="csrf-check", key=FormKey,
                                    evidence=f"Token length={len(Token)} (< {MIN_LENGTH})"))
        else:
            Entropy = ShannonEntropy(Token)
            if Entropy < MIN_ENTROPY:
                Findings.append(Finding("Anti-CSRF token has low entropy", url, severity="medium",
                                        module="csrf-check", key=FormKey,
                                        evidence=f"Shannon entropy={Entropy:.2f} (< {MIN_ENTROPY}) - "
                                                 f"token may be predictable/guessable"))
    return Findings


def ShannonEntropy(text):
    if not text:
        return 0.0
    Counts = {}
    for Character in text:
        Counts[Character] = Counts.get(Character, 0) + 1
    return -sum((Count / len(text)) * math.log2(Count / len(text)) for Count in Counts.values())
