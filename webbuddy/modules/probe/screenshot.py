import os
import re

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module


@Module(batch=True, dependencies=["http-probe"], tools=["gowitness"],
        description="Captures screenshots of live hosts with gowitness")
def Screenshot(targets: list[str], context: Context) -> list[Asset]:
    Hosts = list(dict.fromkeys(context.Assets(kind="live_host") or targets))
    if not Hosts:
        return []

    ScreenshotDirectory = os.path.join(context.bin, "screenshots")
    os.makedirs(ScreenshotDirectory, exist_ok=True)
    HostFile = context.WriteList(Hosts, "screenshot_input.txt")

    Command = ["gowitness", "scan", "file", "-f", HostFile, "--screenshot-path", ScreenshotDirectory]
    with open(os.path.join(context.bin, "gowitness.txt"), "w") as File:
        RunTool(Command, File, name="gowitness", timeout=1800)

    Files = sorted(os.listdir(ScreenshotDirectory))
    Assets = []
    for Host in Hosts:
        Pattern = FilePattern(Host)
        Matches = [Name for Name in Files if Pattern.match(Name)]
        if Matches:
            Assets.append(Asset(Host, "screenshot", module="screenshot",
                                metadata={"files": [os.path.join(ScreenshotDirectory, Name) for Name in Matches]}))
    return Assets


def FilePattern(target: str) -> re.Pattern:
    # gowitness names files SafeFileName(url): non letters/digits/dots become "-",
    # e.g. https://example.com:443 -> https---example.com-443.jpeg
    Host = target.split("://", 1)[-1].split("/", 1)[0].rsplit(":", 1)[0].lower()
    Safe = re.sub(r"[^\w.]|_", "-", Host)
    # Host is always followed by "-<port>"
    return re.compile(rf"^https?---{re.escape(Safe)}-", re.IGNORECASE)
