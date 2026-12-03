# Shared nuclei runner: native stdout becomes the module's view file,
# JSONL goes to a temp file and is parsed into Findings

import json
import os
import tempfile

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import http
from webbuddy.sdk.types import Finding


def Run(context, hosts: list[str], name: str, tags: str | None = None, templates: list | None = None,
        arguments: list | None = None, limit: int = 150, concurrency: int = 25,
        timeout: int = 7200) -> list[Finding]:
    if not hosts:
        return []

    # Map --rate delay to a requests/sec ceiling
    Limit, Workers = limit, concurrency
    if getattr(context, "rate", 0) and context.rate > 0:
        Limit = max(1, int(round(1.0 / context.rate)))
        Workers = min(concurrency, 10)

    InputFile = context.WriteList(hosts, f"{name}_input.txt")
    Handle, JsonlPath = tempfile.mkstemp(prefix=f"webbuddy-nuclei-{name}-", suffix=".jsonl")
    os.close(Handle)
    Command = ["nuclei", "-l", InputFile, "-rl", str(Limit), "-c", str(Workers),
               "-jle", JsonlPath, "-silent"]
    if tags:
        Command += ["-tags", tags]
    for Template in (templates or []):
        Command += ["-t", Template]
    Command += list(arguments or [])
    if getattr(context, "resolvers", ""):
        Command += ["-r", context.resolvers]
    Command += http.ToolArguments(context.http or {})

    ViewPath = os.path.join(context.bin, "view", f"{name}.txt")
    os.makedirs(os.path.dirname(ViewPath), exist_ok=True)
    try:
        with open(ViewPath, "w") as View:
            RunTool(Command, View, name="nuclei", timeout=timeout)
        return Parse(JsonlPath, name)
    finally:
        try:
            os.remove(JsonlPath)
        except OSError:
            pass


def Parse(path: str, name: str) -> list[Finding]:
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
            Details = Record.get("info") or {}
            Title = Details.get("name") or Record.get("template-id", "finding")
            Severity = (Details.get("severity") or "info").lower()
            Target = Record.get("matched-at") or Record.get("host", "")
            Key = (Title, Target)
            if Key in Seen:
                continue
            Seen.add(Key)
            Findings.append(Finding(Title, Target, severity=Severity, module=name,
                                    evidence=Record.get("template-id", "")))
    return Findings
