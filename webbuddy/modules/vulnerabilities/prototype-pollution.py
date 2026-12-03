import json
import re
import secrets
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

# protoscan injects __proto__[x]=x and reads it back from window; with no browser we
# inject the same gadgets over HTTP and watch for the marker surfacing where it shouldn't.
SCRIPT_BLOCK = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


@Module(dependencies=["http-probe"],
        description="Injects __proto__/constructor.prototype gadgets and checks for client- and server-side prototype pollution",
        options=[Option("target", "Test only this URL instead of the discovered host")])
def PrototypePollution(target, context):
    Url = target if target.startswith("http") else f"https://{target}"
    if not (urllib.parse.urlparse(Url).hostname):
        return []

    Findings = []
    Findings += ClientSideCheck(Url, context)
    Findings += ServerSideCheck(Url, context)
    return Findings


# Reflected-gadget heuristic: the injected marker turning up inside inline script is a
# strong sign the query merged into an object that gets serialised back to the page.
def ClientSideCheck(url: str, context):
    Marker = f"wpp{secrets.token_hex(4)}"
    Baseline = http.Get(url, timeout=12, rate=context.rate)
    if not Baseline.status or Baseline.status >= 500:
        return []
    BaselineScripts = ScriptText(Baseline.text)

    Gadgets = {
        "__proto__":               {f"__proto__[{Marker}]": Marker},
        "constructor.prototype":   {f"constructor[prototype][{Marker}]": Marker},
    }
    for Label, Parameters in Gadgets.items():
        Response = http.Get(url, parameters=Parameters, timeout=12, rate=context.rate)
        if not Response.status:
            continue
        Injected = ScriptText(Response.text)
        if Marker in Injected and Marker not in BaselineScripts:
            return [Finding("Possible client-side prototype pollution (reflected gadget)", url,
                            severity="medium", module="prototype-pollution", key=Label,
                            evidence=f"Injecting {Label} gadget ({list(Parameters)[0]}={Marker}) reflected the "
                                     f"marker into inline script. Confirm in a browser that window pollution occurs "
                                     f"(e.g. {Label.split('.')[0]}[x] gadget sets Object.prototype.x).")]
    return []


# Server-side gadget: an Express-style app that spreads a polluted prototype will honour
# an injected `status`, letting us force a response code it would never return normally.
def ServerSideCheck(url: str, context):
    ContentType = (http.Get(url, timeout=12, rate=context.rate).headers.get("content-type", "") or "").lower()
    if "json" not in ContentType:
        return []  # only meaningful against a JSON back-end that parses our body

    Code = 400 + secrets.randbelow(99)  # unusual 4xx the app should not otherwise emit
    Payload = json.dumps({"__proto__": {"status": Code}})
    Response = http.Post(url, data=Payload, headers={"Content-Type": "application/json"},
                         timeout=12, rate=context.rate, redirects=False)
    if Response.status == Code:
        return [Finding("Server-side prototype pollution (status gadget)", url,
                        severity="high", module="prototype-pollution", key="status-gadget",
                        evidence=f"POST of {Payload} forced HTTP {Code}. The app merged __proto__ into an object "
                                 f"and read the polluted `status` -- server-side prototype pollution.")]
    return []


def ScriptText(html: str) -> str:
    if not html:
        return ""
    return "\n".join(SCRIPT_BLOCK.findall(html))
