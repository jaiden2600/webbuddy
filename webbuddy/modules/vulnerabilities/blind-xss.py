import os

import yaml

from webbuddy.sdk import Finding, Module, Option, http, inject

KEYS_FILE = os.path.expanduser("~/.webbuddy/keys.yaml")

HEADERS = ("User-Agent", "X-Forwarded-For", "X-Forwarded-Host", "Referer",
            "X-Client-IP", "Origin")
METHODS = ("GET", "POST")
MAX_POSITIONS = 40


@Module(dependencies=["parameter-discovery"],
        description="Plants a user-configured blind-XSS OOB payload in headers and parameters (opt-in, see keys.yaml)",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def BlindXss(target, context):
    Payload = LoadPayload()
    if not Payload:
        return []

    BaseUrl = target if target.startswith("http") else f"https://{target}"
    Vectors = []

    for Header in HEADERS:
        for Method in METHODS:
            http.Request(Method, BaseUrl, headers={Header: Payload}, timeout=8, rate=context.rate)
            Vectors.append(f"{Method} header {Header}")

    for Position in inject.PositionsFor(context, ParameterUrls(context, target))[:MAX_POSITIONS]:
        Position.Send(http, Payload, timeout=8, rate=context.rate)
        Method, Url = Position.Base()
        Vectors.append(f"{Position.label} on {Url}")

    if not Vectors:
        return []
    return [Finding(
        "Blind XSS payload planted", BaseUrl, severity="info", module="blind-xss",
        evidence=f"Injected into {len(Vectors)} vector(s): {'; '.join(Vectors[:15])}"
                 + (f" (+{len(Vectors) - 15} more)" if len(Vectors) > 15 else ""))]


def LoadPayload():
    if not os.path.isfile(KEYS_FILE):
        return None
    try:
        with open(KEYS_FILE) as File:
            Data = yaml.safe_load(File) or {}
    except Exception:
        return None
    Payload = Data.get("blind_xss_payload")
    return Payload.strip() if isinstance(Payload, str) and Payload.strip() else None


def ParameterUrls(context, host):
    Seen, Out = set(), []
    Urls = context.Assets(kind="parameter", source=host) \
        + [Link for Link in context.Assets(kind="url", source=host) if "?" in Link]
    if "?" in host:
        Urls.append(host)
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out
