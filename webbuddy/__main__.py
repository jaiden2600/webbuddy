import argparse
import os
import re
import shutil
import signal
import sys
import tempfile
import textwrap
import time
import urllib.parse

import webbuddy.core.helpers as helpers
from webbuddy import __version__

KNOWN_COMMANDS = {"run", "watch", "modules", "intel", "profiles", "export"}
DEFAULT_CONCURRENCY = 100

BANNER = r"""
$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$'               `$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$
$$$$$$$$$$$$$$$$$$$$$$$$$$$$'                   `$$$$$$$$$$$$$$$$$$$$$$$$$$$$
$$$'`$$$$$$$$$$$$$'`$$$$$$!                       !$$$$$$'`$$$$$$$$$$$$$'`$$$
$$$$  $$$$$$$$$$$  $$$$$$$                         $$$$$$$  $$$$$$$$$$$  $$$$
$$$$. `$' \' \$`  $$$$$$$!                         !$$$$$$$  '$/ `/ `$' .$$$$
$$$$$. !\  i  i .$$$$$$$$                           $$$$$$$$. i  i  /! .$$$$$
$$$$$$   `--`--.$$$$$$$$$                           $$$$$$$$$.--'--'   $$$$$$
$$$$$$L        `$$$$$^^$$                           $$^^$$$$$'        J$$$$$$
$$$$$$$.   .'   ""~   $$$                           $$$   ~""   `.   .$$$$$$$
$$$$$$$$.  ;      .e$$$$$!                         !$$$$$e,      ;  .$$$$$$$$
$$$$$$$$$   `.$$$$$$$$$$$$                         $$$$$$$$$$$$.'   $$$$$$$$$
$$$$$$$$    .$$$$$$$$$$$$$!                       !$$$$$$$$$$$$$.    $$$$$$$$
$$$$$$$     $$$$$$$$$$$$$$$$.                   .$$$$$$$$$$$$$$$$     $$$$$$$
"""


def Main() -> None:
    EnableUtf8()
    if sys.stdout.isatty():
        os.system("clear")
        print(helpers.Banner(BANNER))

    MaybeInsertRun()
    Parser = BuildParser()
    Arguments, Extra = Parser.parse_known_args()
    if not getattr(Arguments, "command", None):
        Parser.print_help()
        return
    # Leftovers may be module-declared flags; only run accepts them
    if Extra and Arguments.command != "run":
        Parser.error(f"unrecognized arguments: {' '.join(Extra)}")
    Arguments.extra = Extra
    try:
        Arguments.function(Arguments, Parser)
    except KeyboardInterrupt:
        helpers.Warn("\nAborted by user - results collected so far are saved")
        sys.exit(130)


def EnableUtf8() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


# Bare target is shorthand for run
def MaybeInsertRun() -> None:
    if len(sys.argv) < 2:
        return
    First = sys.argv[1]
    if First in KNOWN_COMMANDS or First in ("-h", "--help", "--version"):
        return
    sys.argv.insert(1, "run")


def BuildParser() -> argparse.ArgumentParser:
    Parser = argparse.ArgumentParser(
        prog="webbuddy",
        description="Web Buddy - web reconnaissance toolkit.",
        epilog="run 'webbuddy <command> -h' for command-specific help\n"
               "a bare target is shorthand for run:  webbuddy example.com http-probe",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    Parser.add_argument("--version", action="version", version=f"webbuddy {__version__}")
    Commands = Parser.add_subparsers(dest="command", metavar="<command>", title="commands")

    AddRun(Commands)
    AddWatch(Commands)

    Modules = Commands.add_parser("modules", help="List available modules by category")
    Modules.add_argument("--category", metavar="C", default=None, help="Show only one category")
    Modules.add_argument("-f", "--full", action="store_true",
                         help="Show full descriptions plus each module's extra flags and tools")
    Modules.set_defaults(function=CommandModules)

    AddIntel(Commands)
    AddExport(Commands)

    Profiles = Commands.add_parser("profiles", help="List scan profiles (module bundles)")
    Profiles.set_defaults(function=CommandProfiles)

    return Parser


def AddRun(commands) -> None:
    Run = commands.add_parser(
        "run", help="Run modules against a target",
        description="Run one or more modules against a domain, URL, or file of targets.\n"
                    "Select modules by name (see 'webbuddy modules') or with --profile / --all.",
        epilog="examples:\n"
               "  webbuddy run http-probe --target example.com\n"
               "  webbuddy run subdomains-passive dns-resolve http-probe --target example.com\n"
               "  webbuddy run --profile recon --target example.com\n"
               "  webbuddy run lfi-check --target http://x.com/page.php?id=1   # test one URL directly\n"
               "  webbuddy run lfi-check --file urls.txt\n"
               "  webbuddy example.com http-probe            # bare-target shorthand\n"
               "\n"
               "some modules declare their own flags (see 'webbuddy modules --full') - "
               "pass them after the module name",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    Run.add_argument("items", nargs="*", metavar="module|target",
                     help="Module names, and/or a target (domain/url/file path)")
    Run.add_argument("--target", default=None, help="Explicit target - a bare host, or a full URL for "
                                                     "modules that test one URL directly (e.g. lfi-check)")
    Run.add_argument("--file", default=None, help="File of targets/URLs, one per line")
    Run.add_argument("--request", metavar="FILE", default=None,
                     help="Raw HTTP request file (Burp-style: request line + headers + blank line + "
                          "body) - lets body-aware modules (idor-check, json-checks, xml-checks, "
                          "yaml-deserialization) mutate and resend the ACTUAL request instead of a synthetic GET")
    Run.add_argument("--request-scheme", dest="scheme", choices=["http", "https"], default="https",
                     help="Scheme to assume for --request when the request line isn't absolute-form (default: https)")
    Run.add_argument("--profile", metavar="NAME", default=None, help="Use a preset module bundle")
    Run.add_argument("--all", action="store_true", help="Run every registered module")

    Workspace = Run.add_argument_group("workspace")
    Workspace.add_argument("-w", "--workspace", default=None,
                           help="Persist to (or resume) this workspace DIRECTORY. It holds webbuddy.db "
                                "(the database) + one <module>.txt per module + bin/ (raw tool output) - "
                                "browse the files, the DB powers resume/intel. Re-running layers onto it "
                                "and combines. Without -w/--save the run is ephemeral (nothing saved).")
    Workspace.add_argument("--save", action="store_true",
                           help="Persist to an auto-named workspace directory ./<target>/ (like -w ./<target>/)")
    Workspace.add_argument("-o", "--output", metavar="FILE", default=None,
                           help="Write the results (assets + findings) to this one text file, e.g. -o out.txt")
    Workspace.add_argument("--name", default=None, help="Name for the --save directory (single-target scans only)")
    Workspace.add_argument("--new", action="store_true",
                           help="Force a fresh --save workspace instead of resuming an existing one")

    Behavior = Run.add_argument_group("behavior")
    AddScanOptions(Behavior)
    Behavior.add_argument("--tag", metavar="TAG", dest="tags", action="append", default=None,
                          help="Tag this scan (repeatable)")
    Behavior.add_argument("--notes", default=None, help="Free-text notes to attach")
    Behavior.add_argument("--force", action="store_true",
                          help="Re-run every module even if it already completed in this workspace "
                               "(default: skip completed module-runs)")
    Behavior.add_argument("--notify", action="store_true",
                          help="Post a completion summary to the webhook in ~/.webbuddy/config.yaml (Slack/Discord/generic)")

    AddHttpGroup(Run)
    Run.set_defaults(function=CommandRun)


def AddScanOptions(group) -> None:
    group.add_argument("--scope", metavar="FILE", default=None, help="YAML scope file (in/out-of-scope)")
    group.add_argument("--rate", type=float, default=None, metavar="SEC",
                       help="Seconds to wait between requests (default: config rate, else 0)")
    group.add_argument("--concurrency", type=int, default=None, metavar="N",
                       help=f"Max concurrent workers (default: config concurrency, else {DEFAULT_CONCURRENCY})")
    group.add_argument("--timeout", type=int, default=None, metavar="SEC",
                       help="Per-tool wall-clock timeout in seconds, applied to every module in the run "
                            "(overrides module defaults and config; 0 = no limit). Raise it for big lists, "
                            "e.g. --timeout 7200 to let http-probe finish over thousands of hosts")
    group.add_argument("--resolver", metavar="IP[,IP...]", default=None,
                       help="Custom DNS resolver(s) for the tools that resolve (httpx/dnsx/subfinder/"
                            "naabu), comma-separated. Use this when the target's names only resolve via "
                            "a specific resolver, e.g. --resolver 127.0.0.53 on a split-DNS/VPN box")
    group.add_argument("-v", "--verbose", action="store_true", help="Verbose output")


def AddHttpGroup(parser) -> None:
    Http = parser.add_argument_group("http (applies to every request)")
    Http.add_argument("--proxy", metavar="URL", default=None,
                      help="Route all HTTP/HTTPS through this proxy (e.g. http://127.0.0.1:8080 for Burp/ZAP)")
    Http.add_argument("-H", "--header", metavar="'K: V'", dest="headers", action="append", default=None,
                      help="Extra header on every request (repeatable), e.g. -H 'X-Api-Key: abc'")
    Http.add_argument("--cookie", metavar="'K=V'", dest="cookies", action="append", default=None,
                      help="Cookie on every request (repeatable) - enables authenticated scanning")
    Http.add_argument("--auth-bearer", dest="bearer", metavar="TOKEN", default=None,
                      help="Send 'Authorization: Bearer TOKEN' on every request")
    Http.add_argument("--insecure", action="store_true",
                      help="Skip TLS certificate verification (useful behind an intercepting proxy)")
    Http.add_argument("--host-limit", dest="limit", type=int, default=None, metavar="N",
                      help="Max in-flight requests per host across all modules "
                           "(default: config host_limit, else 10)")


def AddWatch(commands) -> None:
    Watch = commands.add_parser(
        "watch", help="Re-scan on an interval and alert on new findings/assets",
        description="Repeatedly scans a target on an interval, diffing each run against the\n"
                    "previous one and (with --notify) alerting only on what's NEW -- new hosts,\n"
                    "new findings. Persists to a workspace directory so each run resumes/updates it.\n"
                    "Ctrl+C to stop.",
        epilog="examples:\n"
               "  webbuddy watch --profile recon --target example.com -w example/ --interval 6h --notify\n"
               "  webbuddy watch subdomains-passive dns-resolve http-probe --target example.com -w example/ --interval 1d\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    Watch.add_argument("items", nargs="*", metavar="module|target",
                       help="Module names, and/or a target (domain/url/file path)")
    Watch.add_argument("--target", default=None, help="Explicit target")
    Watch.add_argument("--file", default=None, help="File of targets, one per line")
    Watch.add_argument("--profile", metavar="NAME", default=None, help="Use a preset module bundle")
    Watch.add_argument("--all", action="store_true", help="Run every registered module")
    Watch.add_argument("-w", "--workspace", required=True, metavar="DIR",
                       help="Persistent workspace directory (required) - each cycle resumes/updates it")
    Watch.add_argument("--interval", required=True, metavar="DURATION",
                       help="Time between cycles: e.g. 90s, 30m, 6h, 1d")
    Watch.add_argument("--cycles", type=int, default=0, metavar="N",
                       help="Stop after N cycles (default: run until Ctrl+C)")
    AddScanOptions(Watch)
    Watch.add_argument("--notify", action="store_true",
                       help="Post NEW findings to the webhook in ~/.webbuddy/config.yaml each cycle")
    AddHttpGroup(Watch)
    # ResolveRun expects these run-only flags
    Watch.set_defaults(function=CommandWatch, request=None, scheme="https")


def AddIntel(commands) -> None:
    Intel = commands.add_parser(
        "intel", help="Analyse a workspace: attack queue, correlation, profile, report, diff",
        description="The intelligence layer reads a workspace's webbuddy.db (never the .txt files)\n"
                    "and turns raw assets/findings into something actionable. Point any subcommand\n"
                    "at a workspace directory or a .db file.",
        epilog="what each does:\n"
               "  queue      the 'what do I attack first' view - hosts ranked by a score that folds in\n"
               "             finding severity, KEV/EPSS exploit data, exposed/interesting surface and\n"
               "             attack-chain position; each with why it matters + a runnable next step\n"
               "  correlate  rank individual findings and stitch them into attack paths (e.g. exposed\n"
               "             .git -> creds -> admin panel), written to correlation.json\n"
               "  profile    a target intelligence profile: tech stack, environments (dev/stage/prod),\n"
               "             high-value assets; --predict guesses likely-vulnerable spots\n"
               "  report     a shareable report (html/md/txt/json/sarif/mcp) of the whole engagement\n"
               "  diff       what changed between two scans/workspaces (new hosts, new findings) -\n"
               "             the engine behind `watch`\n"
               "\n"
               "examples:\n"
               "  webbuddy intel queue discover/                 # top targets to hit now\n"
               "  webbuddy intel correlate discover/ --top 20\n"
               "  webbuddy intel report discover/ --format html\n"
               "  webbuddy intel diff old-scan/ new-scan/\n"
               "\n"
               "outputs land in an intel-<timestamp>/ folder inside the workspace.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    Subcommands = Intel.add_subparsers(dest="subcommand", metavar="<subcommand>")

    Queue = AddIntelWorkspace(Subcommands, "queue", "Ranked 'what to attack now' target queue (start here)")
    Queue.add_argument("--top", type=int, default=10, metavar="N", help="Show the top N targets (default: 10)")
    Queue.set_defaults(function=CommandIntelQueue)

    Correlate = AddIntelWorkspace(Subcommands, "correlate", "Rank findings and build multi-step attack paths")
    Correlate.add_argument("--top", type=int, default=10, metavar="N", help="Show the top N findings (default: 10)")
    Correlate.set_defaults(function=CommandIntelCorrelate)

    Profile = AddIntelWorkspace(Subcommands, "profile", "Build a target profile: tech, environments, high-value assets")
    Profile.add_argument("--predict", action="store_true", help="Predict likely-vulnerable spots from the profile")
    Profile.add_argument("--brief", action="store_true", help="Print the summary only; don't write profile.json")
    Profile.set_defaults(function=CommandIntelProfile)

    Report = AddIntelWorkspace(Subcommands, "report", "Generate a shareable engagement report")
    Report.add_argument("--format", choices=["html", "md", "txt", "json", "mcp", "sarif"], default=None,
                        help="Output format (default: html, or the template's format)")
    Report.add_argument("--template", metavar="NAME", default=None, help="Use a saved report template")
    Report.add_argument("--sections", nargs="+", metavar="SECTION", default=None, help="Only these report sections")
    Report.add_argument("--brief", action="store_true", help="Condensed report")
    Report.add_argument("--finding", type=int, metavar="N", default=None, help="Deep-dive a single finding by index")
    Report.set_defaults(function=CommandIntelReport)

    Diff = Subcommands.add_parser("diff", help="What changed between two scans (new hosts/findings)")
    Diff.add_argument("old", help="Baseline workspace directory or .db file")
    Diff.add_argument("new", help="Newer workspace to compare against the baseline")
    Diff.set_defaults(function=CommandIntelDiff)

    Intel.set_defaults(function=CommandIntelHelp, subcommand=None)


def AddIntelWorkspace(subcommands, name: str, help: str):
    Parser = subcommands.add_parser(name, help=help)
    Parser.add_argument("workspace", nargs="?", default=None, help="A workspace directory or .db file")
    Parser.add_argument("-w", "--workspace", dest="workspaceflag", default=None, help=argparse.SUPPRESS)
    return Parser


def AddExport(commands) -> None:
    Export = commands.add_parser(
        "export", help="Rebuild the browsable .txt view (+ bin/) from a webbuddy.db",
        description="Materialise a scan database into the per-module .txt files + bin/ tool output.\n"
                    "Use it when you have a bare .db and want the browsable view, or to refresh a\n"
                    "stale view in a workspace directory. Reads only - the DB stays the source of truth.",
        epilog="examples:\n"
               "  webbuddy export example.com.db              # -> ./example.com/ (view beside the db)\n"
               "  webbuddy export example.com.db out/         # -> ./out/\n"
               "  webbuddy export discover/                   # refresh the view in the workspace dir\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    Export.add_argument("workspace", help="A workspace directory or .db file to export from")
    Export.add_argument("destination", nargs="?", default=None,
                        help="Directory to write the view into (default: the workspace dir, or a "
                             "sibling folder named after a .db file)")
    Export.set_defaults(function=CommandExport)


# Profile modules first, then named extras; --all wins
def SelectModules(arguments, parser, names: list[str], known: set[str]) -> list[str]:
    Selected = list(names)
    if arguments.profile:
        from webbuddy.core.profiles import LoadProfile
        try:
            Profile = list(dict.fromkeys(LoadProfile(arguments.profile)))
        except (OSError, ValueError) as Problem:
            parser.error(str(Problem))
        Selected = Profile + [Name for Name in Selected if Name not in Profile]
    if arguments.all:
        Selected = sorted(known)
    if not Selected:
        parser.error("no modules selected - name some modules, or use --profile / --all "
                     "(see 'webbuddy modules')")
    Unknown = [Name for Name in Selected if Name not in known]
    if Unknown:
        parser.error(f"unknown module(s): {', '.join(Unknown)} (see 'webbuddy modules')")
    return Selected


# Explicit flags win over config.yaml, then built-in defaults
def ScanSettings(arguments) -> dict:
    Config = helpers.LoadUserConfig() or {}
    return {
        "rate":        arguments.rate if arguments.rate is not None else float(Config.get("rate") or 0.0),
        "concurrency": (arguments.concurrency if arguments.concurrency is not None
                        else int(Config.get("concurrency") or DEFAULT_CONCURRENCY)),
        "resolvers":   arguments.resolver or ConfigResolvers(Config),
    }


def CommandRun(arguments, parser) -> None:
    from webbuddy.core.scan import RunScan
    from webbuddy.sdk.registry import GetModule, ListModules

    if arguments.workspace:
        arguments.workspace = WorkspaceDirectory(arguments.workspace)
    Known = {Spec.name for Spec in ListModules()}
    Targets, Names = ResolveRun(arguments, parser, Known)
    Names = SelectModules(arguments, parser, Names, Known)

    Options = {}
    if arguments.target is not None:
        Options["target"] = arguments.target
    if arguments.file is not None:
        Options["file"] = arguments.file
    Options.update(ParseModuleFlags(arguments.extra, Names, GetModule, parser))

    if not Targets and arguments.workspace:
        Targets = TargetsFromWorkspace(arguments.workspace)
        if len(Targets) == 1:
            helpers.Info(f"No --target given - reusing the workspace's target: {Targets[0]}")
        elif Targets:
            helpers.Info(f"No --target given - re-checking {len(Targets)} host(s) already in the workspace")

    if not Targets:
        parser.error("no target - pass one positionally, or with --target / --file "
                     "(or -w an existing workspace to reuse its hosts)")

    Request = None
    if arguments.request:
        Request = LoadRawRequest(arguments, parser)
        helpers.Info(f"Loaded raw request -> {os.path.abspath(arguments.request)} "
                     f"({Request.method} {Request.url}, {len(Request.body)} body byte(s))")

    Settings = ScanSettings(arguments)
    Jobs = ResolveJobs(arguments, Targets)
    IsMulti = len(Jobs) > 1
    if IsMulti:
        helpers.Info(f"{len(Jobs)} targets -> one workspace each")

    Common = dict(scope=arguments.scope, tags=arguments.tags, notes=arguments.notes,
                  isVerbose=arguments.verbose, options=Options, request=Request,
                  shouldResume=not arguments.force, http=BuildHttpConfig(arguments, parser),
                  shouldNotify=arguments.notify, timeout=arguments.timeout, **Settings)

    for Index, (JobTargets, Workspace, IsEphemeral) in enumerate(Jobs, 1):
        if IsMulti:
            print()
            helpers.Note(f"[{Index}/{len(Jobs)}] {JobTargets[0]} -> {Workspace}")
        elif IsEphemeral:
            Note = "Quick run (no workspace)" if arguments.output else "Ephemeral run - nothing saved"
            helpers.Info(Note + (f" - writing results to {arguments.output}" if arguments.output else ""))
        else:
            helpers.Note(f"Workspace: {os.path.abspath(Workspace)}")

        try:
            RunScan(JobTargets, Names, Workspace, isEphemeral=IsEphemeral, **Common)
            if arguments.output:
                DumpToFile(Workspace, OutputPath(arguments.output, JobTargets[0], IsMulti))
            elif IsEphemeral:
                PrintEphemeralSummary(Workspace)
        finally:
            if IsEphemeral:
                shutil.rmtree(Workspace, ignore_errors=True)


# One -o file per target when a run splits into several workspaces
def OutputPath(path: str, target: str, isMulti: bool) -> str:
    if not isMulti:
        return path
    Stem, Extension = os.path.splitext(path)
    return f"{Stem}-{Sanitize(target)}{Extension or '.txt'}"


def DumpToFile(workspace: str, path: str) -> None:
    from webbuddy.core.database import Database, ResolveDatabasePath
    from webbuddy.core.export import AssetLine, FindingLine, SortFindings
    if not os.path.isfile(ResolveDatabasePath(workspace)):
        return
    ScanDatabase = Database(workspace)
    try:
        Assets = sorted({AssetLine(Value, Metadata) for Value, Kind, Module, Metadata in ScanDatabase.AssetRows()})
        Findings = SortFindings(ScanDatabase.AllFindings())
    finally:
        ScanDatabase.Close()

    with open(path, "w", encoding="utf-8") as File:
        for Line in Assets:
            File.write(Line + "\n")
        if Assets and Findings:
            File.write("\n")
        for Finding in Findings:
            File.write(FindingLine(Finding) + "\n")
    helpers.Ok(f"Output written -> {os.path.abspath(path)} "
               f"({len(Assets)} asset(s), {len(Findings)} finding(s))")


def CommandWatch(arguments, parser) -> None:
    from webbuddy.core import notify
    from webbuddy.core.database import ResolveDatabasePath
    from webbuddy.core.scan import RunScan
    from webbuddy.sdk.registry import ListModules

    Interval = ParseInterval(arguments.interval)
    if Interval is None:
        parser.error(f"--interval must look like 90s / 30m / 6h / 1d (got {arguments.interval!r})")
    arguments.workspace = WorkspaceDirectory(arguments.workspace)

    Known = {Spec.name for Spec in ListModules()}
    Targets, Names = ResolveRun(arguments, parser, Known)
    Names = SelectModules(arguments, parser, Names, Known)
    if not Targets:
        parser.error("no target - pass one positionally, or with --target / --file")

    HttpConfig = BuildHttpConfig(arguments, parser)
    Settings = ScanSettings(arguments)
    DatabasePath = ResolveDatabasePath(arguments.workspace)
    Handle, PreviousPath = tempfile.mkstemp(prefix="webbuddy-watch-", suffix=".db")
    os.close(Handle)

    Label = Targets[0] if len(Targets) == 1 else f"{len(Targets)} targets"
    helpers.Note(f"watch: {Label} every {arguments.interval} -> {os.path.abspath(arguments.workspace)}"
                 + (" (notify on new findings)" if arguments.notify else ""))

    Cycle = 0
    try:
        while True:
            Cycle += 1
            helpers.Info(f"\n=== cycle {Cycle} @ {time.strftime('%Y-%m-%d %H:%M:%S')} ===")
            HasPrevious = os.path.isfile(DatabasePath)
            if HasPrevious:
                shutil.copy2(DatabasePath, PreviousPath)

            RunScan(list(Targets), Names, arguments.workspace, scope=arguments.scope,
                    isVerbose=arguments.verbose, http=HttpConfig, shouldResume=False,
                    timeout=arguments.timeout, **Settings)

            if HasPrevious:
                ReportWatchDiff(PreviousPath, arguments.workspace, arguments.notify, notify)

            if arguments.cycles and Cycle >= arguments.cycles:
                helpers.Ok(f"watch: reached {arguments.cycles} cycle(s), stopping")
                return
            helpers.Info(f"watch: sleeping {arguments.interval} until the next cycle (Ctrl+C to stop)")
            # RunScan's skip-module handler would swallow Ctrl+C here
            signal.signal(signal.SIGINT, signal.default_int_handler)
            try:
                time.sleep(Interval)
            except KeyboardInterrupt:
                helpers.Warn("\nwatch stopped")
                return
    finally:
        if os.path.exists(PreviousPath):
            os.remove(PreviousPath)


# "nuclei" diffs findings, "subdomains" diffs hosts
def ReportWatchDiff(previous: str, workspace: str, shouldNotify: bool, notify) -> None:
    from webbuddy.intelligence.diff import ScanDiff
    from webbuddy.intelligence.source import ScanSource
    Old = ScanSource(previous)
    New = ScanSource(workspace)
    try:
        Result = ScanDiff(Old, New).Run()
        NewFindings = (Result.get("nuclei") or {}).get("added", [])
        NewHosts = (Result.get("subdomains") or {}).get("added", [])
        helpers.Ok(f"watch: {len(NewFindings)} new finding(s), {len(NewHosts)} new host(s) this cycle")
        for Line in NewFindings[:10]:
            print(helpers.Dim(f"    + {Line}"))
        if shouldNotify and (NewFindings or NewHosts):
            notify.NotifyWatchDiff(workspace, NewFindings, NewHosts)
    finally:
        Old.Close()
        New.Close()


# "90s" / "30m" / "6h" / "1d" / bare seconds
def ParseInterval(text: str) -> int | None:
    Match = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text), re.I)
    if not Match or int(Match.group(1)) == 0:
        return None
    return int(Match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[Match.group(2).lower()]


# Selected modules' declared options become real --flags
def ParseModuleFlags(extra: list[str], names: list[str], getModule, parser) -> dict:
    Declared = {}
    for Name in names:
        try:
            Spec = getModule(Name)
        except KeyError:
            continue
        for Option in Spec.options:
            if Option.name not in ("target", "file"):
                Declared[Option.name] = Option

    if not Declared:
        if extra:
            parser.error(f"unrecognized arguments: {' '.join(extra)}")
        return {}

    Flags = argparse.ArgumentParser(add_help=False)
    for Option in Declared.values():
        Flags.add_argument(f"--{Option.name}", default=Option.default, help=Option.help)
    Parsed, Leftover = Flags.parse_known_args(extra)
    if Leftover:
        parser.error(f"unrecognized arguments: {' '.join(Leftover)}")
    return {Key: Value for Key, Value in vars(Parsed).items() if Value is not None}


# Comma string or YAML list
def ConfigResolvers(config: dict) -> str:
    Value = config.get("resolvers")
    if isinstance(Value, list):
        return ",".join(str(Item).strip() for Item in Value if str(Item).strip())
    return str(Value).strip() if Value else ""


# Flags over config.yaml defaults (proxy, insecure, headers, cookies)
def BuildHttpConfig(arguments, parser) -> dict:
    Config = helpers.LoadUserConfig() or {}
    Headers = {str(Key): str(Value) for Key, Value in (Config.get("headers") or {}).items()}
    Cookies = {str(Key): str(Value) for Key, Value in (Config.get("cookies") or {}).items()}

    for Raw in (arguments.headers or []):
        if ":" not in Raw:
            parser.error(f"--header must be 'Key: Value' (got {Raw!r})")
        Key, Value = Raw.split(":", 1)
        Headers[Key.strip()] = Value.strip()
    for Raw in (arguments.cookies or []):
        if "=" not in Raw:
            parser.error(f"--cookie must be 'Key=Value' (got {Raw!r})")
        Key, Value = Raw.split("=", 1)
        Cookies[Key.strip()] = Value.strip()
    if arguments.bearer:
        Headers["Authorization"] = f"Bearer {arguments.bearer}"

    if arguments.scope and not os.path.isfile(arguments.scope):
        parser.error(f"scope file not found: {arguments.scope}")
    if arguments.limit is not None and arguments.limit < 1:
        parser.error("--host-limit must be at least 1")

    return {
        "proxy":    arguments.proxy or Config.get("proxy"),
        "cookies":  Cookies,
        "headers":  Headers,
        "insecure": bool(arguments.insecure or Config.get("insecure")),
        "limit":    arguments.limit or Config.get("host_limit"),
    }


EPHEMERAL_LIST_KINDS = ("url", "endpoint", "api_endpoint", "graphql_endpoint")
EPHEMERAL_LIST_CAP = 50


def PrintEphemeralSummary(workspace: str) -> None:
    from webbuddy.core.database import Database
    from webbuddy.core.export import SortFindings
    ScanDatabase = Database(workspace)
    try:
        Findings = SortFindings(ScanDatabase.AllFindings())
        ByKind = {Kind: ScanDatabase.AssetsByKind(Kind) for Kind in ScanDatabase.AssetKinds()}
        Metadata = {Kind: ScanDatabase.AssetMetadata(Kind) for Kind in EPHEMERAL_LIST_KINDS if Kind in ByKind}
    finally:
        ScanDatabase.Close()

    AssetCount = sum(len(Values) for Values in ByKind.values())
    if not Findings and not AssetCount:
        print(f"{helpers.Cyan('[*]')} "
              + helpers.Dim("Nothing found. (ephemeral run - nothing was saved; use -w/--save to persist)"))
        return

    if Findings:
        print(f"\n=== {len(Findings)} finding(s) - ephemeral run, use -w/--save to persist ===\n")
        for Finding in Findings:
            Severity = Finding.get("severity") or "info"
            Line = (f"  {helpers.SeverityColor(Severity, helpers.SeverityTag(Severity))} "
                    f"{Finding.get('title', '')}  ->  {Finding.get('target', '')}")
            Evidence = " ".join(str(Finding.get("evidence") or "").split())
            if Evidence:
                Line += helpers.Dim(f"  ::  {Evidence[:160]}")
            print(Line)
        print()

    if AssetCount:
        print(f"=== {AssetCount} asset(s) discovered - use -w/--save to keep them ===\n")
        for Kind, Values in ByKind.items():
            print(f"  {helpers.Cyan(Kind)}  {helpers.Dim(f'({len(Values)})')}")
            if Kind not in EPHEMERAL_LIST_KINDS:
                continue
            KindMetadata = Metadata.get(Kind, [])
            for Index, Value in enumerate(Values[:EPHEMERAL_LIST_CAP]):
                Status = (KindMetadata[Index] or {}).get("status") if Index < len(KindMetadata) else None
                Tag = helpers.Dim(f"[{Status}] ") if Status else ""
                print(f"      {Tag}{Value}")
            if len(Values) > EPHEMERAL_LIST_CAP:
                print(helpers.Dim(f"      +{len(Values) - EPHEMERAL_LIST_CAP} more"))
        print()


# (targets, module names) from positionals and target flags
def ResolveRun(arguments, parser, known: set[str]) -> tuple[list[str], list[str]]:
    Items = list(arguments.items)
    Modules = [Item for Item in Items if Item in known]
    Extras = [Item for Item in Items if Item not in known]

    # A target file is one campaign with one workspace
    arguments.targetfile = None

    Targets = []
    if arguments.request:
        Targets = [HostOf(LoadRawRequest(arguments, parser).url)]
    elif arguments.file:
        Targets = ReadTargets(arguments.file, parser)
        arguments.targetfile = arguments.file
        helpers.Info(f"Loaded {len(Targets)} target(s) from {arguments.file}")
    elif arguments.target:
        Targets = [arguments.target]
    elif Extras:
        First, Extras = Extras[0], Extras[1:]
        if os.path.isfile(First):
            Targets = ReadTargets(First, parser)
            arguments.targetfile = First
            helpers.Info(f"Loaded {len(Targets)} target(s) from {First}")
        else:
            Targets = [First]
    # Leftovers are likely typoed modules; keep them so they're reported
    return Targets, Modules + Extras


# Host kinds a resumed run re-checks, most refined first
WORKSPACE_HOST_KINDS = ("live_host", "resolved", "host", "subdomain")


# Single-target workspace reuses its host; multi-target reuses discovered hosts
def TargetsFromWorkspace(workspace: str) -> list[str]:
    from webbuddy.core.database import Database, ResolveDatabasePath
    if not os.path.isfile(ResolveDatabasePath(workspace)):
        return []
    ScanDatabase = Database(workspace)
    try:
        Label = (ScanDatabase.Scan().get("target") or "").strip()
        if Label and " " not in Label:
            return [Label]
        Hosts = []
        for Kind in WORKSPACE_HOST_KINDS:
            Hosts += ScanDatabase.AssetsByKind(Kind)
        return list(dict.fromkeys(Hosts))
    finally:
        ScanDatabase.Close()


def ReadTargets(path: str, parser) -> list[str]:
    try:
        with open(path, errors="ignore") as File:
            return list(dict.fromkeys(Line.strip() for Line in File
                                      if Line.strip() and not Line.lstrip().startswith("#")))
    except OSError as Problem:
        parser.error(f"can't read targets file {path}: {Problem}")


def HostOf(url: str) -> str:
    return urllib.parse.urlparse(url).hostname or url


def LoadRawRequest(arguments, parser):
    try:
        return ParseRawRequest(arguments.request, arguments.scheme)
    except (OSError, ValueError) as Problem:
        parser.error(str(Problem))


def ParseRawRequest(path: str, scheme: str):
    from webbuddy.sdk import RawRequest
    with open(path, "rb") as File:
        Raw = File.read().replace(b"\r\n", b"\n")
    HeaderPart, Separator, Body = Raw.partition(b"\n\n")
    Lines = HeaderPart.decode(errors="ignore").split("\n")
    if not Lines or not Lines[0].strip():
        raise ValueError(f"{path} doesn't look like a raw HTTP request (empty request line)")

    Method, Target, Protocol = (Lines[0].split(" ", 2) + ["", "", ""])[:3]
    Headers = {}
    for Line in Lines[1:]:
        if ":" in Line:
            Key, Value = Line.split(":", 1)
            Headers[Key.strip()] = Value.strip()

    Host = next((Value for Key, Value in Headers.items() if Key.lower() == "host"), "")
    if Target.startswith(("http://", "https://")):
        Url = Target
    elif Host:
        Url = f"{scheme}://{Host}{Target}"
    else:
        raise ValueError(f"{path} has no Host header and the request line isn't absolute-form")

    return RawRequest(Method, Url, Headers, Body.decode(errors="ignore"))


# [(targets, workspace, isEphemeral)]: -w is one workspace for everything;
# --save names one per positional target, or one per target file
def ResolveJobs(arguments, targets: list[str]) -> list[tuple[list[str], str, bool]]:
    if not (arguments.workspace or arguments.save):
        return [(targets, tempfile.mkdtemp(prefix="webbuddy-"), True)]

    if arguments.workspace:
        return [(targets, arguments.workspace, False)]

    if arguments.targetfile or len(targets) == 1:
        if arguments.targetfile:
            Base = arguments.name or os.path.splitext(os.path.basename(arguments.targetfile))[0] or "scan"
        else:
            Base = arguments.name or Sanitize(targets[0])
        return [(targets, SaveDirectory(Base, arguments), False)]
    return [([Target], SaveDirectory(Sanitize(Target), arguments), False) for Target in targets]


# Resumes ./<base> unless --new asks for a fresh timestamped one
def SaveDirectory(base: str, arguments) -> str:
    Path = os.path.join(".", base)
    if arguments.new and os.path.exists(Path):
        Path = os.path.join(".", f"{base}_{int(time.time())}")
    return Path


def WorkspaceDirectory(path: str) -> str:
    return path[:-3] if path.endswith(".db") else path


def Sanitize(target: str) -> str:
    Host = re.sub(r"^\w+://", "", target).split("/")[0].split(":")[0]
    return re.sub(r"[^A-Za-z0-9._-]", "_", Host) or "scan"


MODULES_MAX_WIDTH = 100
MODULES_NAME_CAP = 30
MODULES_INDENT = "  "
DASH = "-"
DOT = helpers.Glyph("·", ".")
# Compact view keeps the lead clause and never ends on filler
CLAUSE_BREAKS = ("; ", ": ", " - ")
DANGLING_WORDS = {"a", "an", "and", "the", "to", "of", "on", "in", "into", "for", "from",
                  "via", "with", "against", "by", "or", "as", "at"}


def CommandModules(arguments, parser) -> None:
    from webbuddy.sdk.registry import ModuleOrigins, ModulesByCategory
    Groups = ModulesByCategory()
    Origins = ModuleOrigins()
    if arguments.category:
        Groups = {Category: Specs for Category, Specs in Groups.items() if Category == arguments.category}
    if not any(Groups.values()):
        print("No modules registered." if not arguments.category
              else f"No modules in category '{arguments.category}'.")
        return

    Width = min(MODULES_MAX_WIDTH, shutil.get_terminal_size((MODULES_MAX_WIDTH, 20)).columns)
    AllSpecs = [Spec for Specs in Groups.values() for Spec in Specs]
    NameWidth = min(MODULES_NAME_CAP, max(len(Spec.name) for Spec in AllSpecs))

    Summary = f"{len(AllSpecs)} modules"
    print(f"\n{MODULES_INDENT}{helpers.Bold(Summary)}"
          + helpers.Dim(f" across {len(Groups)} categor{'y' if len(Groups) == 1 else 'ies'}"))

    for Category, Specs in Groups.items():
        Heading = f"{Category} ({len(Specs)})"
        Fill = max(3, Width - len(MODULES_INDENT) - len(Heading) - 1)
        print(f"\n{MODULES_INDENT}{helpers.Magenta(Category)} {helpers.Dim(f'({len(Specs)})')} "
              f"{helpers.Dim(DASH * Fill)}")
        for Spec in Specs:
            print(ModuleRow(Spec, NameWidth, Width, Origins.get(Spec.name) == "user", arguments.full))
            if arguments.full:
                print()

    Hints = ["webbuddy run <module> --target <host>", "--category <name> to filter"]
    if not arguments.full:
        Hints.append("--full for details")
    Joined = f"  {helpers.Glyph('·', '|')}  ".join(Hints)
    if len(MODULES_INDENT + Joined) > Width:
        Joined = f"\n{MODULES_INDENT}".join(Hints)
    print("\n" + MODULES_INDENT + helpers.Dim(Joined) + "\n")


# name ········ description  [user]
def ModuleRow(spec, nameWidth: int, width: int, isUser: bool, isFull: bool) -> str:
    Leader = " " + DOT * max(1, nameWidth - len(spec.name) + 1) + " "
    Prefix = f"{MODULES_INDENT}{spec.name}{helpers.Dim(Leader)}"
    Column = len(MODULES_INDENT) + max(nameWidth, len(spec.name)) + 3
    Tag = "  [user]" if isUser else ""
    Text = " ".join((spec.description or "").split())
    Room = max(20, width - Column - len(Tag))

    if not isFull:
        return Prefix + ShortDescription(Text, Room) + helpers.Dim(Tag)

    Padding = " " * Column
    Lines = textwrap.wrap(Text, max(20, width - Column)) or [""]
    Output = [Prefix + Lines[0] + helpers.Dim(Tag)] + [Padding + Line for Line in Lines[1:]]
    Flags = [f"--{Option.name}" for Option in spec.options if Option.name not in ("target", "file")]
    Details = []
    if Flags:
        Details.append("flags: " + " ".join(Flags))
    if spec.tools:
        Details.append("tools: " + ", ".join(spec.tools))
    if Details:
        Output.append(Padding + helpers.Dim("   ".join(Details)))
    return "\n".join(Output)


# Lead clause only, cut on a word boundary
def ShortDescription(text: str, limit: int) -> str:
    # Whitespace-led parentheses only, so $((A*B)) survives
    Text = re.sub(r"\s+\([^()]*\)", "", text)
    for Break in CLAUSE_BREAKS:
        Text = Text.split(Break, 1)[0]
    Text = Text.rstrip(" .,;")
    if len(Text) <= limit:
        return Text
    Trail = helpers.Glyph("…", "...")
    Words = Text[:limit - len(Trail)].rsplit(" ", 1)[0].split()
    while len(Words) > 1 and Words[-1].lower() in DANGLING_WORDS:
        Words.pop()
    return " ".join(Words).rstrip(" ,;/") + Trail


def CommandProfiles(arguments, parser) -> None:
    from webbuddy.core.profiles import ListProfiles
    Profiles = ListProfiles()
    if not Profiles:
        print("No profiles found.")
        return
    NameWidth = max(len(Profile["name"]) for Profile in Profiles)
    print("\nScan profiles (use with: webbuddy run --profile NAME --target ...):\n")
    for Profile in Profiles:
        print(f"  {helpers.Magenta(Profile['name'].ljust(NameWidth))}  {Profile['description']}")
        print(helpers.Dim(f"  {'':<{NameWidth}}  modules: {', '.join(Profile['modules'])}") + "\n")


def CommandIntelHelp(arguments, parser) -> None:
    parser.parse_args(["intel", "-h"])


def RequireWorkspace(arguments, parser) -> None:
    arguments.workspace = arguments.workspace or getattr(arguments, "workspaceflag", None)
    if not arguments.workspace:
        parser.error(f"intel {arguments.subcommand} needs a workspace - a directory or .db file, "
                     f"e.g. webbuddy intel {arguments.subcommand} ./scan/  (or -w ./scan/)")


def CommandIntelQueue(arguments, parser) -> None:
    RequireWorkspace(arguments, parser)
    from webbuddy.core import intel
    intel.Queue(arguments.workspace, top=arguments.top)


def CommandIntelCorrelate(arguments, parser) -> None:
    RequireWorkspace(arguments, parser)
    from webbuddy.core import intel
    intel.Correlate(arguments.workspace, top=arguments.top)


def CommandIntelProfile(arguments, parser) -> None:
    RequireWorkspace(arguments, parser)
    from webbuddy.core import intel
    intel.Profile(arguments.workspace, shouldPredict=arguments.predict, isBrief=arguments.brief)


def CommandIntelReport(arguments, parser) -> None:
    RequireWorkspace(arguments, parser)
    from webbuddy.core import intel
    intel.Report(arguments.workspace, format=arguments.format, template=arguments.template,
                 sections=arguments.sections, isBrief=arguments.brief, rank=arguments.finding)


def CommandIntelDiff(arguments, parser) -> None:
    from webbuddy.core import intel
    intel.Diff(arguments.old, arguments.new)


def CommandExport(arguments, parser) -> None:
    from webbuddy.core.database import Database, ResolveDatabasePath
    from webbuddy.core.export import Export

    DatabasePath = ResolveDatabasePath(arguments.workspace)
    if not os.path.isfile(DatabasePath):
        parser.error(f"no scan database at {DatabasePath} - pass a workspace directory or a .db file")

    # A bare .db gets a sibling folder named after it
    Destination = arguments.destination
    if not Destination:
        Destination = (os.path.splitext(arguments.workspace)[0] if arguments.workspace.endswith(".db")
                       else arguments.workspace)

    ScanDatabase = Database(DatabasePath)
    try:
        Export(ScanDatabase, Destination)
    finally:
        ScanDatabase.Close()
    helpers.Ok(f"Exported view -> {os.path.abspath(Destination)}  (per-module .txt + bin/)")


if __name__ == "__main__":
    Main()
