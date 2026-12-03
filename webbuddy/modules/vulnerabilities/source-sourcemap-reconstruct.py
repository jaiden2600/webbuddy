# Pairs a source map's `sources` paths with `sourcesContent` and writes each file

import json
import os
import re

from webbuddy.sdk import Finding, Module, http

MAX_FILES = 500
MAX_FILE_SIZE = 5_000_000


@Module(dependencies=["secrets-source-map"],
        description="Reconstructs original source files from exposed JavaScript source maps (.map)")
def SourceSourcemapReconstruct(target, context):
    MapUrls = context.Assets(kind="source_map", source=target)
    if not MapUrls:
        return []

    Findings = []
    for MapUrl in MapUrls:
        Findings += Reconstruct(MapUrl, target, context)
    return Findings


def Reconstruct(mapUrl, target, context):
    Response = http.Get(mapUrl, timeout=15, rate=context.rate)
    if not Response.status or not Response.text:
        return []

    Sources = ParseSourceMap(Response.text)
    if not Sources:
        return []
    Sources = Sources[:MAX_FILES]

    OutDirectory = os.path.join(context.bin, "sourcemap-recon", SafeName(target), SafeName(MapName(mapUrl)))
    Recovered = []
    for Path, Content in Sources:
        if WriteFile(OutDirectory, Path, Content):
            Recovered.append(Path)

    if not Recovered:
        return []
    return [Finding("Source code reconstructed from exposed JavaScript source map", mapUrl,
                    severity="high", module="source-sourcemap-reconstruct",
                    evidence=f"{len(Recovered)} original source file(s) recovered to {OutDirectory}, "
                             f"e.g. {', '.join(Recovered[:5])}")]


def ParseSourceMap(text):
    # (path, content) pairs; only inline sourcesContent is recoverable
    try:
        Data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(Data, dict):
        return []
    Sources = Data.get("sources") or []
    Contents = Data.get("sourcesContent") or []
    Out = []
    for Index, Path in enumerate(Sources):
        if Index >= len(Contents):
            break
        Content = Contents[Index]
        if isinstance(Path, str) and isinstance(Content, str):
            Out.append((Path, Content))
    return Out


def WriteFile(output, path, content):
    # Safe relative path so a malicious map can't escape the recon dir
    Relative = re.sub(r"^\w+://", "", path)
    Relative = re.sub(r"\.\.+", ".", Relative).lstrip("/")
    Relative = "".join(Character if Character.isalnum() or Character in "._-/" else "_" for Character in Relative) or "unnamed"
    FullPath = os.path.join(output, *[Part for Part in Relative.split("/") if Part])
    try:
        os.makedirs(os.path.dirname(FullPath) or output, exist_ok=True)
        with open(FullPath, "w", encoding="utf-8", errors="ignore") as File:
            File.write(content[:MAX_FILE_SIZE])
    except OSError:
        return False
    return True


def MapName(url):
    return url.split("?")[0].rsplit("/", 1)[-1] or "sourcemap"


def SafeName(value):
    return re.sub(r"[^\w.-]", "_", value)[:80]
