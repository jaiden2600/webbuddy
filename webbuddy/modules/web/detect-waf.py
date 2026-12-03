import json
import os
import re

from webbuddy.sdk import Context, Finding, Module

SIGNATURES_PATH = os.path.join(os.path.dirname(__file__), "data", "waf-signatures.json")


def LoadSignatures() -> list:
    try:
        with open(SIGNATURES_PATH, encoding="utf-8") as File:
            return json.load(File) or []
    except (OSError, json.JSONDecodeError):
        return []


SIGNATURES = LoadSignatures()


@Module(dependencies=["http-probe"],
        description="Fingerprints the WAF/CDN in front of a host from response headers/cookies/content")
def DetectWaf(target: str, context: Context) -> list:
    if not SIGNATURES:
        return []

    Url = target if target.startswith("http") else f"https://{target}"
    Response = context.CachedGet(Url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    Cookie = "\n".join(Response.headers.GetAll("Set-Cookie"))
    Hit = Match(Response.headers, Cookie, Response.text or "")
    if not Hit:
        return []
    return [Finding(f"WAF detected: {Hit}", Url, severity="info", module="detect-waf",
                    evidence="Matched via response headers/cookies/content")]


def Match(headers, cookie: str, body: str) -> str | None:
    for Signature in SIGNATURES:
        Kind, Pattern = Signature.get("kind"), Signature.get("pattern") or ""
        try:
            if Kind == "header":
                Value = headers.get(Signature.get("key") or "")
                if Value and re.search(Pattern, Value, re.I):
                    return Signature.get("waf")
            elif Kind == "cookie":
                if cookie and re.search(Pattern, cookie, re.I):
                    return Signature.get("waf")
            elif Kind == "content":
                if body and re.search(Pattern, body, re.I):
                    return Signature.get("waf")
        except re.error:
            continue
    return None
