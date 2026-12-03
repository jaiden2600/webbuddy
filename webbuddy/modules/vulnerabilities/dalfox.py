import json
import os
import shutil

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Finding, Module, Option

MAX_URLS = 100

# Finding type -> label; "I" dropped
TYPE_LABEL = {"V": "verified", "A": "AST DOM", "R": "reflected"}
TYPE_SEVERITY = {"V": "critical", "R": "high", "A": "high"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}


@Module(dependencies=["parameter-discovery", "reflected-parameters"], tools=["dalfox"],
        description="Runs the dalfox XSS scanner over discovered parameter URLs (wrapper -- requires the dalfox binary)",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def DalfoxScan(target, context):
    if not shutil.which("dalfox"):
        context.Log("dalfox: binary not found (install with: cargo install dalfox)")
        return []

    Urls = TargetUrls(context, target)
    if not Urls:
        return []

    InFile = context.WriteList(Urls, f"dalfox_input_{Safe(target)}.txt")
    OutFile = os.path.join(context.bin, f"dalfox_{Safe(target)}.json")
    Command = ["dalfox", "scan", InFile, "--format", "json", "--silence", "--no-color"]

    # Drop stderr so stdout stays JSON; keep partial output on timeout
    with open(OutFile, "w") as File:
        try:
            helpers.RunTool(Command, File, name="dalfox", timeout=1800)
        except TimeoutError:
            context.Log("dalfox: timed out, parsing partial output")

    return Parse(OutFile)


def Parse(path):
    if not os.path.isfile(path):
        return []
    try:
        with open(path, errors="ignore") as File:
            Data = json.load(File)
    except (json.JSONDecodeError, OSError, ValueError):
        return []

    Findings, Seen = [], set()
    for Item in Data.get("findings") or []:
        Type = Item.get("type", "")
        if Type not in TYPE_LABEL:
            continue
        Poc = Item.get("data") or Item.get("evidence") or ""
        Parameter = Item.get("param", "")
        Key = (Poc, Parameter, Item.get("payload", ""))
        if Key in Seen:
            continue
        Seen.add(Key)

        Label = TYPE_LABEL[Type]
        Severity = MapSeverity(Item.get("severity", ""), Type)
        Title = f"XSS ({Label})" + (f": parameter {Parameter!r}" if Parameter else "")
        Findings.append(Finding(
            Title, Poc or Item.get("method", ""), severity=Severity, module="dalfox",
            evidence=f"dalfox {Label} XSS in parameter {Parameter!r} with payload {Item.get('payload', '')!r}"
                     + (f" (CWE-{Item['cwe']})" if Item.get("cwe") else "")
                     + (f"; PoC: {Poc}" if Poc else "")))
    return Findings


def MapSeverity(severity, findingType):
    Severity = (severity or "").lower()
    if Severity in SEVERITIES:
        return Severity
    return TYPE_SEVERITY.get(findingType, "medium")


def TargetUrls(context, host):
    # Reflected params first, then discovered, then target
    Seen, Out = set(), []
    Urls = context.Assets(kind="reflected_param", source=host) \
        + context.Assets(kind="parameter", source=host) \
        + [Link for Link in context.Assets(kind="url", source=host) if "?" in Link]
    if "?" in host:
        Urls.append(host)
    Urls.append(host if host.startswith("http") else f"https://{host}")
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out[:MAX_URLS]


def Safe(host):
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)[:60]
