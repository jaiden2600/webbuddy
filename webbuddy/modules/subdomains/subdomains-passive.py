import os
import re
import subprocess
import time

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module

# Tools leak banners, emails and cert subjects into output
HOSTNAME_RE = re.compile(
    r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
OUTPUT_FILES = ("subfinder.txt", "assetfinder.txt", "findomain.txt")


def CleanHostname(value: str) -> str | None:
    Host = value.strip().lower().rstrip(".")
    if Host.startswith("*."):
        Host = Host[2:]
    if not Host or len(Host) > 253 or not HOSTNAME_RE.match(Host):
        return None
    if not Host.rsplit(".", 1)[-1].isalpha():
        return None
    return Host


@Module(batch=True,
        tools=["subfinder", "assetfinder", "findomain"],
        description="Enumerates subdomains via subfinder, assetfinder and findomain")
def Subdomains(targets: list[str], context: Context) -> list[Asset]:
    RootsFile = context.WriteList(targets, "roots.txt")

    SubfinderFile = os.path.join(context.bin, "subfinder.txt")
    AssetfinderFile = os.path.join(context.bin, "assetfinder.txt")
    FindomainFile = os.path.join(context.bin, "findomain.txt")

    SubfinderCommand = ["subfinder", "-dL", RootsFile, "-all", "-silent", "-o", SubfinderFile]
    if context.resolvers:
        SubfinderCommand += ["-r", context.resolvers]

    # Run all three in parallel
    Processes = {}
    with open(RootsFile) as RootsInput, open(AssetfinderFile, "w") as AssetfinderOutput:
        try:
            Processes["subfinder"] = helpers.Popen(
                SubfinderCommand, subprocess.DEVNULL, name="subfinder")
            Processes["assetfinder"] = helpers.Popen(
                ["assetfinder", "--subs-only"], AssetfinderOutput, name="assetfinder", stdin=RootsInput)
            Processes["findomain"] = helpers.Popen(
                ["findomain", "--quiet", "-u", FindomainFile, "--file", RootsFile],
                subprocess.DEVNULL, name="findomain")

            Start = time.monotonic()
            for Name, Process in Processes.items():
                Remaining = Start + helpers.GetToolTimeout(Name, 1800) - time.monotonic()
                try:
                    Process.wait(timeout=max(Remaining, 0.1))
                except subprocess.TimeoutExpired:
                    pass
        finally:
            # Timed out or interrupted
            for Process in Processes.values():
                if Process.poll() is None:
                    Process.kill()
                    Process.wait()

    Seen = set()
    for FileName in OUTPUT_FILES:
        FilePath = os.path.join(context.bin, FileName)
        if not os.path.isfile(FilePath):
            continue
        with open(FilePath, errors="ignore") as File:
            for Line in File:
                Host = CleanHostname(Line)
                if Host:
                    Seen.add(Host)

    return [Asset(Host, "subdomain", module="subdomains-passive") for Host in sorted(Seen)]
