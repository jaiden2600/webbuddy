import json
import os
import re
from datetime import datetime

from webbuddy.core.database import OutputBase, ResolveDatabasePath
from webbuddy.core.helpers import Bold, Dim, Error, Note, Ok, SeverityColor, SeverityTag, Warn
from webbuddy.intelligence.correlation import CorrelationEngine
from webbuddy.intelligence.diff import ScanDiff
from webbuddy.intelligence.profiler import TargetProfiler
from webbuddy.intelligence.report import ReportGenerator
from webbuddy.intelligence.source import ScanSource
from webbuddy.intelligence.templates import LoadTemplate

HOT_HOST = re.compile(
    r"(^|[.-])(dev|test|testing|stage|staging|uat|qa|preprod|pre-prod|internal|int|corp|admin|"
    r"jenkins|gitlab|grafana|kibana|jira|vpn|api)([.-]|$)", re.I)
HOT_PATH = re.compile(
    r"(/admin|/manage|/console|/dashboard|/actuator|/debug|/graphql|/swagger|/api-docs|/openapi|"
    r"/upload|/backup|/\.git|/\.env|/config|/internal|/setup|/install|/phpmyadmin|/wp-admin)", re.I)
MAX_HIGHLIGHTS = 12


def HasDatabase(workspace: str) -> bool:
    DatabasePath = ResolveDatabasePath(workspace)
    if not os.path.isfile(DatabasePath):
        Error(f"no scan database at {DatabasePath} | see webbuddy import")
        return False
    return True


def IntelDirectory(workspace: str) -> str:
    Stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    BaseDirectory, Prefix = OutputBase(workspace)
    Destination = os.path.join(BaseDirectory, f"{Prefix}intel-{Stamp}")
    os.makedirs(Destination, exist_ok=True)
    return Destination


def WriteJson(path: str, data) -> None:
    with open(path, "w", encoding="utf-8") as File:
        json.dump(data, File, indent=2)


def Queue(workspace: str, top: int = 10) -> None:
    if not HasDatabase(workspace):
        return
    Source = ScanSource(workspace)
    try:
        Result = CorrelationEngine(Source).Run()
        Targets = Result.get("priority_targets", [])
        Summary = Result.get("summary", {})

        if Summary.get("text"):
            Verdict = Summary.get("verdict", "info")
            print(f"\n{SeverityColor(Verdict, SeverityTag(Verdict))} {Summary['text']}\n")

        if not Targets:
            Note("No priority targets - run more modules, or nothing rose above the noise floor")
            return

        print(f"Target Queue - {len(Targets)} host(s), attack the top ones first:\n")
        for Target in Targets[:top]:
            PrintQueueRow(Target)

        Highlights = SurfaceHighlights(Source, {Target.get("host", "") for Target in Targets})
        PrintHighlights(Highlights)

        Path = os.path.join(IntelDirectory(workspace), "queue.json")
        WriteJson(Path, {"summary": Summary, "targets": Targets, "highlights": Highlights})
        if len(Targets) > top:
            print(Dim(f"    ... +{len(Targets) - top} more (see {Path})"))
        Ok(f"Saved -> {Path}")
    finally:
        Source.Close()


def PrintQueueRow(target: dict) -> None:
    Severity = target.get("severity", "info")
    Host = target.get("host", "")
    Rank = target.get("rank", 0)
    Score = target.get("score", 0)
    Chain = "  (in attack chain)" if target.get("in_attack_path") else ""
    Cdn = "  (behind CDN/WAF)" if target.get("behind_cdn") else ""
    print(f"  {SeverityColor(Severity, f'[#{Rank}]')} score {Score:>5.1f}  {Host}"
          f"  - {target.get('finding_count', 0)} finding(s){Chain}{Cdn}")

    Why = target.get("why") or []
    if Why:
        print(Dim(f"       why:  {'; '.join(Why[:3])}"))
    if target.get("recommended_action"):
        print(f"       {Bold('next')}: {target['recommended_action']}")

    for Action in target.get("actions", []):
        if Action.get("command"):
            print(Dim(f"       run:  {Action['command']}"))
            break
    print()


def IsInterestingHost(host: str) -> bool:
    return bool(HOT_HOST.search(host or ""))


def IsInterestingPath(url: str) -> bool:
    return bool(HOT_PATH.search(url or ""))


def SurfaceHighlights(source: ScanSource, hosts: set) -> dict:
    Subdomains = [Subdomain for Subdomain in source.Lines("subdomains.txt")
                  if IsInterestingHost(Subdomain) and Subdomain not in hosts][:MAX_HIGHLIGHTS]
    Endpoints: list[str] = []
    Seen: set = set()
    for Url in source.Lines("endpoints.txt") + source.Lines("api_endpoints.txt"):
        Base = Url.split("?")[0]
        if IsInterestingPath(Url) and Base not in Seen:
            Seen.add(Base)
            Endpoints.append(Url)
    return {"subdomains": Subdomains, "endpoints": Endpoints[:MAX_HIGHLIGHTS]}


def PrintHighlights(highlights: dict) -> None:
    Subdomains = highlights.get("subdomains") or []
    Endpoints = highlights.get("endpoints") or []
    if not Subdomains and not Endpoints:
        return
    print(Bold("Attack Surface Highlights") + Dim("  (interesting assets, no finding yet)"))
    for Subdomain in Subdomains:
        print(Dim(f"    host      {Subdomain}"))
    for Url in Endpoints:
        print(Dim(f"    endpoint  {Url}"))
    print()


def Correlate(workspace: str, top: int = 10) -> None:
    if not HasDatabase(workspace):
        return
    Source = ScanSource(workspace)
    try:
        Result = CorrelationEngine(Source).Run()
        Findings = Result.get("findings") or []
        if not Findings:
            Note("No findings - run some modules first")
            return
        Path = os.path.join(IntelDirectory(workspace), "correlation.json")
        WriteJson(Path, Result)
        for Finding in Findings[:top]:
            Severity = Finding.get("severity", "info")
            Tag = SeverityColor(Severity, SeverityTag(Severity, 10))
            print(f"[{Finding.get('rank', 0):>3}] {Tag} score={Finding.get('score', 0):>5.1f}  {Finding.get('title', '')}")
            print(f"       {Finding.get('target', '')}")
        Ok(f"\nSaved -> {Path}")
    finally:
        Source.Close()


def Profile(workspace: str, shouldPredict: bool = False, isBrief: bool = False) -> None:
    if not HasDatabase(workspace):
        return
    Source = ScanSource(workspace)
    try:
        Result = TargetProfiler(Source).Analyze(shouldPredict=shouldPredict)
        PrintProfile(Result)
        if not isBrief:
            Path = os.path.join(IntelDirectory(workspace), "profile.json")
            WriteJson(Path, Result)
            Ok(f"\nSaved -> {Path}")
    finally:
        Source.Close()


def Report(workspace: str, format: str | None = None, template: str | None = None,
           sections: list[str] | None = None, isBrief: bool = False, rank: int | None = None) -> None:
    if not HasDatabase(workspace):
        return
    Source = ScanSource(workspace)
    try:
        # Profile first; correlation reads its environments
        try:
            Profiler = TargetProfiler(Source)
            Profiler.Save(Profiler.Analyze())
        except Exception as Failure:
            Warn(f"profiling failed, report continues without it: {Failure}")
        try:
            Correlation = CorrelationEngine(Source)
            Correlation.Save(Correlation.Run())
        except Exception as Failure:
            Warn(f"correlation failed, report continues without it: {Failure}")

        Template = LoadTemplate(template) if template else None
        Format = format or (Template.get("format", "html") if Template else "html")
        Extension = "md" if Format in ("md", "txt") else "mcp.json" if Format == "mcp" else Format

        Path = os.path.join(IntelDirectory(workspace), f"report.{Extension}")
        ReportGenerator(Source, sections=sections, isBrief=isBrief,
                        template=Template, rank=rank).Save(Path, Format)
        Ok(f"Report saved -> {Path}")
    finally:
        Source.Close()


def Diff(old: str, new: str) -> None:
    if not (HasDatabase(old) and HasDatabase(new)):
        return
    OldSource = ScanSource(old)
    NewSource = ScanSource(new)
    try:
        Differ = ScanDiff(OldSource, NewSource)
        Result = Differ.Run()
        Differ.PrintSummary(Result)
        Base = os.path.join(IntelDirectory(new), "diff_report")
        Differ.SaveReport(Result, Base)
        Ok(f"\nSaved {Base}.json and {Base}.txt")
    finally:
        OldSource.Close()
        NewSource.Close()


def PrintProfile(profile: dict) -> None:
    Summary = profile.get("surface_summary", {})
    print(f"\nTarget Profile: {profile.get('target', 'unknown')}")
    print(f"  Subdomains:  {Summary.get('total_subdomains', 0)}")
    print(f"  Live hosts:  {Summary.get('live_hosts', 0)}")
    print(f"  Endpoints:   {Summary.get('total_endpoints', 0)}")
    Targets = profile.get("high_value_targets", [])
    if Targets:
        print(f"\nHigh-Value Targets ({len(Targets)}):")
        for Target in Targets[:10]:
            Priority = Target.get("priority", "")
            print(f"  {SeverityColor(Priority, SeverityTag(Priority, 10))} {Target.get('asset', '')}")
