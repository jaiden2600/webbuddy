import os
import urllib.parse

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, http


@Module(batch=True, tools=["katana"],
        description="Actively crawls hosts for URLs with katana (session-aware: honours --proxy/--cookie/-H)")
def ActiveUrlExtract(targets: list[str], context: Context) -> list:
    HostsFile = context.WriteList(targets, "katana_input.txt")
    OutputFile = os.path.join(context.bin, "katana.txt")
    Command = ["katana", "-list", HostsFile, "-o", OutputFile, "-kf", "all", "-aff",
               "-fx", "-jc", "-c", "150", "-iqp", "-ct", "10m"]
    Command += http.ToolArguments(context.http or {})
    with open(os.path.join(context.bin, "katana_stdout.txt"), "w") as File:
        try:
            helpers.RunTool(Command, File, name="katana", timeout=3600)
        except TimeoutError:
            pass

    return Parse(OutputFile)


def Parse(path: str) -> list:
    if not os.path.isfile(path):
        return []
    Assets, Seen = [], set()
    with open(path, errors="ignore") as File:
        for Line in File:
            Url = Line.strip()
            if not Url or Url in Seen:
                continue
            Seen.add(Url)
            try:
                Host = urllib.parse.urlparse(Url).hostname or ""
            except ValueError:
                continue
            Assets.append(Asset(Url, "url", source=Host.lower(), module="web-spider"))
    return Assets
