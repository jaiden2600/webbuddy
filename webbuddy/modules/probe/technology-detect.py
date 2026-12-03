import json
import os
import shutil
import subprocess
import tempfile

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module

TEMPLATE_PATH = "http/technologies"
REPOSITORY_URL = "https://github.com/projectdiscovery/nuclei-templates"
CACHE = os.path.join(tempfile.gettempdir(), "webbuddy-nuclei-technologies")
REPOSITORY = os.path.join(CACHE, "repo")


@Module(batch=True, dependencies=["http-probe"], tools=["nuclei", "git"],
        description="Detects technologies by running nuclei's http/technologies templates")
def TechnologyDetect(targets: list[str], context: Context) -> list[Asset]:
    Templates = FindLocal() or FetchTemplates(context)
    if not Templates:
        context.Log("technology-detect: templates unavailable (need nuclei -update-templates or git)")
        return []

    Hosts = context.Assets(kind="live_host") or context.Assets(kind="resolved") or list(targets)
    if not Hosts:
        return []

    HostFile = context.WriteList(list(dict.fromkeys(Hosts)), "techdetect_hosts.txt")
    # Native output is the module view; JSON goes to a temp file
    ViewPath = os.path.join(context.bin, "view", "technology-detect.txt")
    os.makedirs(os.path.dirname(ViewPath), exist_ok=True)
    Handle, JsonFile = tempfile.mkstemp(prefix="webbuddy-nuclei-techdetect-", suffix=".jsonl")
    os.close(Handle)
    try:
        with open(ViewPath, "w") as File:
            RunTool(["nuclei", "-l", HostFile, "-t", Templates, "-jle", JsonFile, "-silent"],
                    File, name="nuclei", timeout=3600)
        return Parse(JsonFile)
    finally:
        try:
            os.remove(JsonFile)
        except OSError:
            pass


def FindLocal() -> str | None:
    for Base in DefaultDirectories():
        Path = os.path.join(Base, *TEMPLATE_PATH.split("/"))
        if HasYaml(Path):
            return Path
    return None


def DefaultDirectories() -> list[str]:
    Directories = []
    Config = os.path.expanduser("~/.config/nuclei/.templates-config.json")
    if os.path.isfile(Config):
        try:
            with open(Config) as File:
                Directory = json.load(File).get("nuclei-templates-directory")
            if Directory:
                Directories.append(os.path.expanduser(Directory))
        except (OSError, ValueError, AttributeError):
            pass
    Directories.append(os.path.expanduser("~/nuclei-templates"))
    Directories.append(os.path.expanduser("~/.local/nuclei-templates"))
    return Directories


def FetchTemplates(context: Context) -> str | None:
    Path = os.path.join(REPOSITORY, *TEMPLATE_PATH.split("/"))
    if HasYaml(Path):
        return Path
    if not shutil.which("git"):
        return None
    context.Log(f"technology-detect: fetching {TEMPLATE_PATH} templates -> {REPOSITORY}")
    shutil.rmtree(REPOSITORY, ignore_errors=True)
    os.makedirs(CACHE, exist_ok=True)
    Commands = [
        (["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", REPOSITORY_URL, REPOSITORY], 300),
        (["git", "-C", REPOSITORY, "sparse-checkout", "set", TEMPLATE_PATH], 180),
    ]
    for Command, Timeout in Commands:
        try:
            Process = RunTool(Command, subprocess.DEVNULL, name="git", timeout=Timeout)
        except (OSError, TimeoutError):
            return None
        if Process is None or Process.returncode != 0:
            return None
    return Path if HasYaml(Path) else None


def HasYaml(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    return any(Name.endswith((".yaml", ".yml")) for Walk in os.walk(path) for Name in Walk[2])


def Parse(path: str) -> list[Asset]:
    # One fingerprint asset per host
    if not os.path.isfile(path):
        return []
    ByHost: dict[str, set[str]] = {}
    with open(path, errors="ignore") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
            except json.JSONDecodeError:
                continue
            TemplateInfo = Record.get("info") or {}
            # matcher-name is the concrete detection (nginx, cloudflare)
            Name = Record.get("matcher-name") or TemplateInfo.get("name") or Record.get("template-id") or "technology"
            Host = Record.get("matched-at") or Record.get("host") or ""
            if Host:
                ByHost.setdefault(Host, set()).add(Name)

    Assets = []
    for Host, Names in sorted(ByHost.items()):
        Value = f"{Host} [{', '.join(sorted(Names))}]"
        Assets.append(Asset(Value, "fingerprint", source=Host, module="technology-detect"))
    return Assets
