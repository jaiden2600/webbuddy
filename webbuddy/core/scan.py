# Phase runner: enumeration modules grow the target set, check modules run
# against the discovered hosts

import os
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import webbuddy.core.helpers as helpers
from webbuddy.core.database import Database, ResolveDatabasePath
from webbuddy.core.scope import ScopeFilter
from webbuddy.sdk.registry import ResolveOrder
from webbuddy.sdk.types import Asset, Context, Finding

# Batch modules and these categories run in the enumeration phase
ENUMERATION_CATEGORIES = ("osint", "subdomains", "dns", "probe")

PHASE_SEQUENCE = ["osint", "subdomains", "dns", "probe", "content-discovery", "web", "vulnerabilities"]
PHASE_TITLES = {
    "osint":             "OSINT & Passive Intelligence",
    "subdomains":        "Subdomain Enumeration",
    "dns":               "DNS Resolution",
    "probe":             "HTTP & Port Probing",
    "content-discovery": "Content Discovery",
    "web":               "Web Discovery",
    "vulnerabilities":   "Vulnerability Scanning",
}

# Asset kinds that become scan targets, most refined first
TARGET_PRIORITY = ["live_host", "resolved", "host", "subdomain"]
SCANNABLE = set(TARGET_PRIORITY)

BRANCH = helpers.Glyph("└", "\\")
NAME_WIDTH = 26


def RunScan(targets: list[str], names: list[str], workspace: str, rate: float = 0.0,
            concurrency: int = 100, scope: str | None = None, tags: list | None = None,
            notes: str | None = None, isVerbose: bool = False, options: dict | None = None,
            isEphemeral: bool = False, request=None, shouldResume: bool = True,
            http: dict | None = None, shouldNotify: bool = False, resolvers: str = "",
            timeout: int | None = None) -> None:
    helpers.VERBOSE = isVerbose
    helpers.TIMEOUT_OVERRIDE = timeout
    Modules = ResolveOrder(names)
    if not Modules:
        helpers.Warn("No known modules to run")
        return

    # Missing scope file must not silently mean "everything"
    if scope and not os.path.isfile(scope):
        helpers.Error(f"Scope file not found -> {os.path.abspath(scope)} (refusing to scan without it)")
        return
    Scope = ScopeFilter(scope)

    from webbuddy.sdk import http as httpclient
    HttpConfig = http or {}
    httpclient.Configure(**HttpConfig, scope=Scope)
    if HttpConfig.get("proxy"):
        helpers.Info(f"HTTP proxy -> {HttpConfig['proxy']}"
                     + (" (TLS verification off)" if HttpConfig.get("insecure") else ""))
    if HttpConfig.get("cookies") or HttpConfig.get("headers"):
        helpers.Info(f"Authenticated scan - {len(HttpConfig.get('cookies') or {})} cookie(s), "
                     f"{len(HttpConfig.get('headers') or {})} custom header(s) on every request")

    DatabasePath = os.path.abspath(ResolveDatabasePath(workspace))
    HadDatabase = os.path.isfile(DatabasePath)
    ScanDatabase = Database(workspace)
    Label = targets[0] if len(targets) == 1 else f"{len(targets)} targets"
    ScanDatabase.Init(Label, tags=tags, notes=notes)
    if not isEphemeral:
        helpers.Info(f"{'Resumed' if HadDatabase else 'Created'} project database -> {DatabasePath}")

    Completed = ScanDatabase.CompletedModuleTargets() if shouldResume else set()
    if HadDatabase and Completed:
        helpers.Info(f"Resuming - {len(Completed)} completed module-run(s) will be skipped "
                     f"(use --force to re-run them)")
    elif HadDatabase and not shouldResume:
        helpers.Info("--force - re-running every module in this workspace")

    if len(targets) == 1:
        helpers.Info(f"Target: {targets[0]}")
    else:
        helpers.Info(f"{len(targets)} targets loaded")
    helpers.Info(f"{len(Modules)} module(s) selected: {Truncate([Spec.name for Spec in Modules], 10)}")
    helpers.Info(f"Concurrency: {concurrency} worker(s), rate: {rate}s between requests per host, "
                 f"{httpclient.HOST_LIMIT} in flight per host"
                 + (" (ephemeral -- deleted on exit)" if isEphemeral else ""))
    if timeout is not None:
        helpers.Info(f"Tool timeout override: {'no limit' if not timeout else f'{timeout}s'} per tool "
                     f"(applies to every module)")

    MissingTools: dict = {}
    for Spec in Modules:
        for Tool in Spec.CheckTools():
            MissingTools.setdefault(Tool, set()).add(Spec.name)
    if MissingTools:
        helpers.Warn(f"{len(MissingTools)} tool(s) not on PATH - the modules needing them will no-op (scan continues):")
        for Tool, Needing in sorted(MissingTools.items()):
            helpers.Warn(f"    {Tool:<14} needed by: {Truncate(sorted(Needing), 6)}")

    if scope:
        helpers.Info(f"Scope file loaded -> {os.path.abspath(scope)} "
                     f"({len(Scope.data.get('in_scope') or [])} in-scope, "
                     f"{len(Scope.data.get('out_of_scope') or [])} out-of-scope rule(s)); "
                     f"out-of-scope requests are refused")

    # Scratch dir, folded into the DB at the end
    Scratch = tempfile.mkdtemp(prefix="webbuddy-bin-")
    ScanContext = Context(workspace=workspace, bin=Scratch, rate=rate, concurrency=concurrency,
                          scope=Scope, options=options, request=request, resolvers=resolvers)
    ScanContext.http = httpclient.Snapshot()
    if resolvers:
        helpers.Info(f"Custom DNS resolver(s) -> {resolvers}")
    helpers.Info(f"Module working directory -> {Scratch}")
    helpers.InstallInterruptHandler()

    Enumeration = [Spec for Spec in Modules if IsEnumeration(Spec)]
    Checks = [Spec for Spec in Modules if not IsEnumeration(Spec)]

    # Resumed runs start from every host already discovered
    Active = list(dict.fromkeys(targets))
    if Scope.data:
        Excluded = [Target for Target in Active if not Scope.IsInScope(Target)]
        if Excluded:
            helpers.Warn(f"{len(Excluded)} target(s) out of scope, skipped: {Truncate(Excluded, 5)}")
        Active = [Target for Target in Active if Scope.IsInScope(Target)]
    Seen = set(Active)
    for Value, Kind, Source in ScanDatabase.AllAssets():
        if Kind in SCANNABLE and Value not in Seen and Scope.IsInScope(Value):
            Active.append(Value)
            Seen.add(Value)
    ScanStart = time.time()

    ArchivedCount = 0
    try:
        RunModulePhases(Enumeration, Active, ScanContext, ScanDatabase, Completed, shouldExtend=True)

        if Checks:
            CheckTargets = SelectCheckTargets(ScanDatabase, Active)
            print()
            print(helpers.Cyan(f"{len(CheckTargets)} host(s) discovered - running checks against each"))
            RunModulePhases(Checks, CheckTargets, ScanContext, ScanDatabase, Completed, shouldExtend=False)

        ScanDatabase.SetStatus("completed")
    except KeyboardInterrupt:
        ScanDatabase.SetStatus("interrupted")
        raise
    except Exception:
        ScanDatabase.SetStatus("failed")
        raise
    finally:
        ReportProblems(ScanDatabase.ModuleRuns())
        if httpclient.BLOCKED:
            Hosts = sorted(httpclient.BLOCKED, key=lambda host: -httpclient.BLOCKED[host])
            helpers.Warn(f"{sum(httpclient.BLOCKED.values())} request(s) to {len(Hosts)} out-of-scope "
                         f"host(s) refused: {Truncate(Hosts, 6)}")

        if isEphemeral:
            shutil.rmtree(ScanContext.bin, ignore_errors=True)
        else:
            ArchivedCount = ArchiveScratch(ScanContext.bin, ScanDatabase)
            WriteView(ScanDatabase, workspace)

        if shouldNotify:
            from webbuddy.core import notify
            notify.NotifyScanComplete(ScanDatabase, Label, DatabasePath)

        ScanDatabase.Close()

    helpers.Ok(f"\nScan complete in {FormatDuration(time.time() - ScanStart)}")
    if not isEphemeral:
        print(helpers.Dim(f"    workspace: {os.path.abspath(workspace)}  "
                          f"(webbuddy.db + per-module .txt + bin/)"))
        print(helpers.Dim(f"    {ArchivedCount} tool output(s) stored"))


def ReportProblems(runs: list[dict]) -> None:
    Failed = [Run for Run in runs if Run.get("status") == "failed"]
    if Failed:
        ByModule: dict = {}
        for Run in Failed:
            ByModule.setdefault(Run["module"], Run.get("error") or "error")
        helpers.Warn(f"{len(Failed)} module-run(s) failed and were skipped (scan continued):")
        for Name, Problem in sorted(ByModule.items()):
            helpers.Warn(f"    {Name:<{NAME_WIDTH}} {str(Problem)[:70]}")

    Interrupted = sorted({Run["module"] for Run in runs if Run.get("status") == "interrupted"})
    if Interrupted:
        helpers.Warn(f"{len(Interrupted)} module(s) interrupted with Ctrl+C - re-run the same "
                     f"command to retry: {Truncate(Interrupted, 8)}")


# Best effort; never mask the scan's own error
def WriteView(database: Database, workspace: str) -> None:
    from webbuddy.core.export import Export
    try:
        Export(database, workspace)
    except Exception as Problem:
        helpers.Warn(f"Failed to write workspace view: {Problem}")


# Store scratch files in the DB, then delete the dir
def ArchiveScratch(scratch: str, database: Database) -> int:
    if not os.path.isdir(scratch):
        return 0
    Count = 0
    for Root, Directories, Files in os.walk(scratch):
        for Name in Files:
            Full = os.path.join(Root, Name)
            Relative = os.path.relpath(Full, scratch).replace(os.sep, "/")
            try:
                with open(Full, "rb") as File:
                    database.StoreToolOutput(Relative, File.read())
                Count += 1
            except OSError:
                continue
    shutil.rmtree(scratch, ignore_errors=True)
    return Count


def RunModulePhases(modules: list, targets: list[str], context: Context, database: Database,
                    completed: set, shouldExtend: bool) -> None:
    Known = set(targets)
    for Phase in OrderedPhases({PhaseKey(Spec) for Spec in modules}):
        Title = PHASE_TITLES.get(Phase, Phase.replace("-", " ").title())
        print()
        print(helpers.Bold(Title))
        Start = time.time()
        for Spec in [Spec for Spec in modules if PhaseKey(Spec) == Phase]:
            # Fresh snapshot so earlier producers feed later consumers
            context.assets = database.AllAssets()
            with LiveTimer(Spec.name):
                Result = RunModuleAcrossTargets(Spec, targets, context, database, completed)
            Findings, Assets, Elapsed, Problem, IsSkipped, IsInterrupted = Result
            if IsInterrupted:
                helpers.ClearInterrupt()
                PrintInterruptedLine(Spec.name)
            elif IsSkipped:
                PrintSkippedLine(Spec.name)
            else:
                PrintModuleLine(Spec.name, len(Findings), len(Assets), Elapsed, Problem)
            if shouldExtend:
                for Discovered in Assets:
                    if Discovered.kind in SCANNABLE and Discovered.value not in Known:
                        targets.append(Discovered.value)
                        Known.add(Discovered.value)
        print(helpers.Dim(f"  {BRANCH} {Title} completed in {FormatDuration(time.time() - Start)}"))


# Spinner + elapsed time on a TTY while a module runs
class LiveTimer:
    FRAMES = helpers.Glyph("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", "|/-\\")

    def __init__(self, label: str):
        self.label = label
        self.stop = threading.Event()
        self.thread = None
        self.isenabled = sys.stdout.isatty() and not helpers.VERBOSE

    def __enter__(self):
        if self.isenabled:
            self.thread = threading.Thread(target=self.Run, daemon=True)
            self.thread.start()
        return self

    def Run(self) -> None:
        Start = time.time()
        Frame = 0
        while not self.stop.wait(0.1):
            Symbol = self.FRAMES[Frame % len(self.FRAMES)]
            sys.stdout.write(f"\r  {helpers.Magenta(Symbol)} {helpers.Magenta(f'{self.label:<{NAME_WIDTH}}')} "
                             f"{helpers.Dim(FormatDuration(time.time() - Start))}   ")
            sys.stdout.flush()
            Frame += 1

    def __exit__(self, *exception):
        self.stop.set()
        if self.thread:
            self.thread.join()
        if self.isenabled:
            sys.stdout.write("\r" + " " * 60 + "\r")
            sys.stdout.flush()


# (findings, assets, elapsed, error, skipped, interrupted)
def RunModuleAcrossTargets(spec, targets: list[str], context: Context, database: Database,
                           completed: set) -> tuple:
    Start = time.time()
    AllFindings, AllAssets, Problem, IsInterrupted = [], [], None, False

    if spec.batch:
        if (spec.name, "*") in completed:
            return [], [], 0.0, None, True, False
        AllFindings, AllAssets, Problem, IsInterrupted = Execute(spec, list(targets), context)
        database.SetModuleStatus(spec.name, "*", ModuleStatus(Problem, IsInterrupted), error=Problem,
                                 findingCount=len(AllFindings), assetCount=len(AllAssets))
    else:
        Remaining = [Target for Target in targets if (spec.name, Target) not in completed]
        if not Remaining:
            return [], [], 0.0, None, True, False
        with ThreadPoolExecutor(max_workers=max(1, context.concurrency)) as Pool:
            Results = list(Pool.map(lambda target: (target,) + Execute(spec, target, context), Remaining))
        for Target, Findings, Assets, TargetProblem, WasInterrupted in Results:
            database.SetModuleStatus(spec.name, Target, ModuleStatus(TargetProblem, WasInterrupted),
                                     error=TargetProblem, findingCount=len(Findings),
                                     assetCount=len(Assets))
            AllFindings += Findings
            AllAssets += Assets
            Problem = TargetProblem or Problem
            IsInterrupted = IsInterrupted or WasInterrupted

    AllAssets = FilterScope(AllAssets, context.scope)
    database.AddFindings(AllFindings)
    database.AddAssets(AllAssets)
    return AllFindings, AllAssets, time.time() - Start, Problem, False, IsInterrupted


def ModuleStatus(problem: str | None, isInterrupted: bool) -> str:
    if isInterrupted:
        return "interrupted"
    return "failed" if problem else "completed"


# (findings, assets, error, interrupted); never raises
def Execute(spec, target, context: Context) -> tuple:
    try:
        Output = spec.Run(target, context)
        Findings = [Item for Item in Output if isinstance(Item, Finding)]
        Assets = [Item for Item in Output if isinstance(Item, Asset)]
        for Item in Findings + Assets:
            if not Item.module:
                Item.module = spec.name
        return Findings, Assets, None, False
    except KeyboardInterrupt:
        return [], [], None, True
    except Exception as Problem:
        return [], [], f"{type(Problem).__name__}: {Problem}", False


def SelectCheckTargets(database: Database, fallback: list[str]) -> list[str]:
    for Kind in TARGET_PRIORITY:
        Values = database.AssetsByKind(Kind)
        if Values:
            return Values
    return fallback


def FilterScope(assets: list[Asset], scope: ScopeFilter | None) -> list[Asset]:
    if not scope or not scope.data:
        return assets
    return [Item for Item in assets if Item.kind not in SCANNABLE or scope.IsInScope(Item.value)]


def IsEnumeration(spec) -> bool:
    return spec.batch or PhaseKey(spec) in ENUMERATION_CATEGORIES


def PhaseKey(spec) -> str:
    return spec.phase or spec.category or "other"


def OrderedPhases(keys: set[str]) -> list[str]:
    Known = [Phase for Phase in PHASE_SEQUENCE if Phase in keys]
    Rest = sorted(Key for Key in keys if Key not in PHASE_SEQUENCE)
    return Known + Rest


# Pad before colouring; ANSI codes break width formatting
def PrintModuleLine(name: str, findings: int, assets: int, elapsed: float, problem: str | None) -> None:
    Mark = helpers.Red("[!]") if problem else helpers.Green("[+]")
    FindingText = f"{findings} findings"
    AssetText = f"{assets} assets"
    FindingColor = helpers.Cyan(FindingText) if findings else helpers.Dim(FindingText)
    AssetColor = helpers.Green(AssetText) if assets else helpers.Dim(AssetText)
    FindingPad = " " * max(1, 16 - len(FindingText))
    AssetPad = " " * max(1, 16 - len(AssetText))
    print(f"  {Mark} {helpers.Magenta(f'{name:<{NAME_WIDTH}}')} {FindingColor}{FindingPad}"
          f"{AssetColor}{AssetPad}{helpers.Dim(FormatDuration(elapsed))}")
    if problem:
        print(helpers.Dim(f"      {problem[:80]}"))


def PrintSkippedLine(name: str) -> None:
    print(f"  {helpers.Dim('[-]')} {helpers.Magenta(f'{name:<{NAME_WIDTH}}')} {helpers.Dim('skipped (already completed)')}")


def PrintInterruptedLine(name: str) -> None:
    print(f"  {helpers.Yellow('[!]')} {helpers.Magenta(f'{name:<{NAME_WIDTH}}')} "
          f"{helpers.Yellow('interrupted - skipped to next (re-run to retry)')}")


def FormatDuration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.3f}s"
    if seconds < 3600:
        return f"{int(seconds) // 60}m{int(seconds) % 60:02d}s"
    return f"{int(seconds) // 3600}h{(int(seconds) % 3600) // 60:02d}m"


def Truncate(items: list[str], limit: int) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f", +{len(items) - limit} more"
