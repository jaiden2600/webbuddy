import hashlib
import json
import os

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Context, Finding, Module, http


@Module(dependencies=["passive-url-extract", "web-spider"], tools=["trufflehog"],
        description="Downloads a host's JavaScript and scans it for secrets with trufflehog")
def JsAnalysis(target: str, context: Context) -> list:
    JsUrls = [Url for Url in dict.fromkeys(context.Assets(kind="url", source=target))
              if Url.split("?")[0].lower().endswith(".js")]
    if not JsUrls:
        return []

    ScriptsDirectory = os.path.join(context.bin, "js")
    FilesDirectory = os.path.join(ScriptsDirectory, Safe(target))
    os.makedirs(FilesDirectory, exist_ok=True)

    UrlMap = {}
    for Url in JsUrls:
        Response = http.Get(Url, timeout=20, rate=context.rate)
        # Skip catch-all HTML served for .js paths
        if (Response.status == 200 and Response.text
                and not Response.headers.get("Content-Type", "").lower().startswith("text/html")):
            FileName = hashlib.md5(Url.encode()).hexdigest() + ".js"
            with open(os.path.join(FilesDirectory, FileName), "w", errors="ignore") as File:
                File.write(Response.text)
            UrlMap[FileName] = Url
    if not UrlMap:
        return []

    # Outside the scanned directory, or trufflehog rescans its own output
    SecretsFile = os.path.join(ScriptsDirectory, f"{Safe(target)}.secrets.jsonl")
    with open(SecretsFile, "w") as File:
        try:
            helpers.RunTool(["trufflehog", "filesystem", FilesDirectory, "--json"],
                            File, name="trufflehog", timeout=1800)
        except TimeoutError:
            pass

    return Parse(SecretsFile, UrlMap, target)


def Parse(path: str, urlMap: dict, target: str) -> list:
    if not os.path.isfile(path):
        return []
    Findings, Seen = [], set()
    with open(path, errors="ignore") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
            except json.JSONDecodeError:
                continue
            if not isinstance(Record, dict):
                continue
            Detector = Record.get("DetectorName") or "unknown"
            IsVerified = bool(Record.get("Verified"))
            Filesystem = ((Record.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
            Source = urlMap.get(os.path.basename(Filesystem.get("file") or ""), target)
            Secret = str(Record.get("Raw") or "")
            # Same secret repeats once per decoder
            Key = (Detector, Source, Secret or Record.get("Redacted"))
            if Key in Seen:
                continue
            Seen.add(Key)
            Evidence = Record.get("Redacted") or (Secret[:4] + "…" if Secret else "")
            LineNumber = Filesystem.get("line")
            Findings.append(Finding(
                f"{'Verified ' if IsVerified else ''}secret ({Detector}) in JavaScript",
                Source,
                severity="high" if IsVerified else "medium",
                module="javascript-analysis",
                evidence=f"{Evidence} (line {LineNumber})" if LineNumber else Evidence,
                key=str(Record.get("Redacted") or Secret),
            ))
    return Findings


def Safe(host: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)
