import json
import os
import re

from webbuddy.sdk import Asset, Context, Finding, Module, http

DATA_DIRECTORY = os.path.join(os.path.dirname(__file__), "data")


def LoadJson(name: str) -> dict:
    try:
        with open(os.path.join(DATA_DIRECTORY, name), encoding="utf-8") as File:
            return json.load(File) or {}
    except (OSError, json.JSONDecodeError):
        return {}


SIGNATURES = LoadJson("cms-signatures.json")
DATABASE = LoadJson("cms-database.json")


@Module(dependencies=["http-probe"],
        description="Fingerprints the CMS via headers, generator meta tag, source signatures, robots.txt, and admin paths")
def CmsDetect(target: str, context: Context) -> list:
    if not SIGNATURES:
        return []

    Url = target if target.startswith("http") else f"https://{target}"
    Response = context.CachedGet(Url, timeout=10, rate=context.rate)
    if not Response.status:
        return []

    Body = Response.text or ""
    HeaderString = "\n".join(f"{Key}: {Value}" for Key, Value in (Response.headers or {}).items())

    CmsId = (Match(SIGNATURES.get("header_literal", []), HeaderString)
             or MatchRegex(SIGNATURES.get("header_regex", []), HeaderString))
    Method = "HTTP headers"

    if not CmsId:
        Generator = GeneratorContent(Body)
        if Generator:
            CmsId = Match(SIGNATURES.get("generator", []), Generator.lower())
            Method = "generator meta tag"

    if not CmsId:
        CmsId = (Match(SIGNATURES.get("source_literal", []), Body)
                 or MatchRegex(SIGNATURES.get("source_regex", []), Body))
        Method = "page source"

    if not CmsId:
        RobotsResponse = http.Get(Url.rstrip("/") + "/robots.txt", timeout=10, rate=context.rate)
        if RobotsResponse.status and RobotsResponse.text:
            CmsId = Match(SIGNATURES.get("robots", []), RobotsResponse.text)
            Method = "robots.txt"

    if not CmsId:
        for Directory in ("/manager/", "/admin/", "/about/"):
            DirectoryResponse = http.Get(Url.rstrip("/") + Directory, timeout=10, rate=context.rate)
            if DirectoryResponse.status and DirectoryResponse.text:
                CmsId = Match(SIGNATURES.get("dirscan", []), DirectoryResponse.text)
                if CmsId:
                    Method = f"directory check ({Directory})"
                    break

    if not CmsId:
        return []

    Entry = DATABASE.get(CmsId) or {"name": CmsId, "url": ""}
    Name = Entry.get("name") or CmsId
    Evidence = f"Detected via {Method}" + (f" - {Entry['url']}" if Entry.get("url") else "")
    # Asset value carries the name; snapshots drop metadata
    return [
        Finding(f"CMS detected: {Name}", Url, severity="info", module="cms-detect", evidence=Evidence),
        Asset(f"{Name}\t{Url}", "cms", source=target, module="cms-detect"),
    ]


def GeneratorContent(html: str) -> str:
    Found = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*)["\']', html, re.I)
    if not Found:
        Found = re.search(r'<meta[^>]+content=["\']([^"\']*)["\'][^>]+name=["\']generator["\']', html, re.I)
    return Found.group(1) if Found else ""


def Match(keys: list, text: str) -> str | None:
    # "a||b:-id" any, "a::::b:-id" all, "a:-id" plain
    for Key in keys:
        if ":-" not in Key:
            continue
        Pattern, CmsId = Key.split(":-", 1)
        if "||" in Pattern:
            if any(Part in text for Part in Pattern.split("||")):
                return CmsId
        elif "::::" in Pattern:
            if all(Part in text for Part in Pattern.split("::::")):
                return CmsId
        elif Pattern in text:
            return CmsId
    return None


def MatchRegex(keys: list, text: str) -> str | None:
    for Key in keys:
        if ":-" not in Key:
            continue
        Pattern, CmsId = Key.split(":-", 1)
        for Alternative in Pattern.split("||"):
            try:
                if re.search(Alternative, text, re.DOTALL):
                    return CmsId
            except re.error:
                continue
    return None
