# Writes the browsable view: <module>.txt per module + bin/ raw tool output
# Nothing reads these back; the DB is the source of truth

import os

from webbuddy.core.database import Database
from webbuddy.sdk.types import SEVERITY_RANK

OUTPUTS_DIRECTORY = "bin"
VIEW_PREFIX = "view/"


def Export(database: Database, destination: str) -> str:
    os.makedirs(destination, exist_ok=True)
    WriteModuleFiles(database, destination)
    WriteToolOutputs(database, destination)
    return destination


def SortFindings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda finding: (SEVERITY_RANK.get(finding.get("severity"), 9),
                                                 finding.get("title") or ""))


# Assets, blank line, findings; bin/view/<module>.txt overrides verbatim
def WriteModuleFiles(database: Database, destination: str) -> None:
    RawViews: dict[str, str] = {}
    for Name in database.ToolOutputNames():
        if Name.startswith(VIEW_PREFIX) and Name.endswith(".txt"):
            RawViews[Name[len(VIEW_PREFIX):-len(".txt")]] = Name

    Assets: dict[str, list[str]] = {}
    for Value, Kind, Module, Metadata in database.AssetRows():
        Assets.setdefault(Module or "unknown", []).append(AssetLine(Value, Metadata))

    Findings: dict[str, list[dict]] = {}
    for Finding in database.AllFindings():
        Findings.setdefault(Finding.get("module") or "unknown", []).append(Finding)

    for Module in set(Assets) | set(Findings) | set(RawViews):
        Path = os.path.join(destination, f"{SafeName(Module)}.txt")

        if Module in RawViews:
            with open(Path, "wb") as File:
                File.write(database.ToolOutputContent(RawViews[Module]))
            continue

        AssetLines = sorted(set(Assets.get(Module, [])))
        ModuleFindings = SortFindings(Findings.get(Module, []))
        if not AssetLines and not ModuleFindings:
            continue
        with open(Path, "w", encoding="utf-8") as File:
            for Line in AssetLines:
                File.write(Line + "\n")
            if AssetLines and ModuleFindings:
                File.write("\n")
            for Finding in ModuleFindings:
                File.write(FindingLine(Finding) + "\n")


def AssetLine(value: str, metadata: dict | None) -> str:
    Status = (metadata or {}).get("status")
    return f"[{Status}] {value}" if Status else value


def FindingLine(finding: dict) -> str:
    Severity = f"[{(finding.get('severity') or 'info').upper()}]"
    Line = f"{Severity:<11}{finding.get('title') or ''}  ->  {finding.get('target') or ''}"
    Evidence = " ".join(str(finding.get("evidence") or "").split())
    if Evidence:
        Line += f"  ::  {Evidence}"
    return Line


def WriteToolOutputs(database: Database, destination: str) -> None:
    Names = [Name for Name in database.ToolOutputNames() if not Name.startswith(VIEW_PREFIX)]
    if not Names:
        return
    OutputDirectory = os.path.realpath(os.path.join(destination, OUTPUTS_DIRECTORY))
    for Name in Names:
        Path = os.path.realpath(os.path.join(OutputDirectory, *Name.split("/")))
        # Never write outside bin/
        if not Path.startswith(OutputDirectory + os.sep):
            continue
        os.makedirs(os.path.dirname(Path), exist_ok=True)
        with open(Path, "wb") as File:
            File.write(database.ToolOutputContent(Name))


def SafeName(name: str) -> str:
    return "".join(Character if Character.isalnum() or Character in "-_." else "_"
                   for Character in (name or "unknown")) or "unknown"
