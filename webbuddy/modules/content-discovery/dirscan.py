import json
import os
import subprocess

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, Option

INTERESTING = {200, 204, 301, 302, 303, 307, 308, 401, 403, 405, 500}
MATCH_CODES = ",".join(str(Code) for Code in sorted(INTERESTING))


@Module(dependencies=["http-probe"], tools=["ffuf"],
        description="Fuzzes each host with a user-supplied wordlist using ffuf (wildcard aware)",
        options=[Option("wordlist", "Path to a custom wordlist file to fuzz with (required)")])
def DirscanCustom(target: str, context: Context) -> list:
    Wordlist = context.Option("wordlist")
    if not Wordlist or not os.path.isfile(Wordlist):
        context.Log("dirscan: pass --wordlist /path/to/list.txt (this module has no default)")
        return []

    Wordlist = NormalizeWordlist(Wordlist, context, target)
    BaseUrl = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    OutputFile = os.path.join(context.bin, f"ffuf_custom_{Safe(target)}.json")
    if os.path.isfile(OutputFile):
        os.remove(OutputFile)
    Command = ["ffuf", "-u", f"{BaseUrl}/FUZZ", "-w", Wordlist, "-ac", "-r",
               "-mc", MATCH_CODES, "-t", "40", "-rate", "50", "-timeout", "10",
               "-se", "-noninteractive", "-s", "-o", OutputFile, "-of", "json"]
    if context.rate > 0:
        Command += ["-p", str(context.rate)]

    with open(os.path.join(context.bin, f"ffuf_custom_{Safe(target)}.log"), "w") as File:
        try:
            helpers.RunTool(Command, File, name="ffuf", timeout=600, stderr=subprocess.STDOUT)
        except TimeoutError:
            pass

    return Parse(OutputFile, target)


def Parse(path: str, target: str) -> list:
    if not os.path.isfile(path):
        return []
    try:
        with open(path) as File:
            Results = (json.load(File) or {}).get("results") or []
    except (json.JSONDecodeError, OSError, AttributeError):
        return []
    Results = [Result for Result in Results if isinstance(Result, dict)]
    if not Results:
        return []

    # Soft-404: most hits share one length
    if len(Results) > 100:
        Lengths = [Result.get("length", 0) for Result in Results]
        Common = max(set(Lengths), key=Lengths.count)
        if Lengths.count(Common) / len(Lengths) >= 0.8:
            return []

    Assets = []
    for Result in Results:
        Status = Result.get("status", 0)
        Url = Result.get("url", "")
        if Status not in INTERESTING or not Url:
            continue
        Assets.append(Asset(Url, "url", source=target, module="dirscan",
                            metadata={"status": Status, "length": Result.get("length", 0)}))
    return Assets


def NormalizeWordlist(path: str, context: Context, target: str) -> str:
    # Strip leading slashes ("/en-us" -> "en-us") and dedupe
    Seen, Lines, IsDirty = set(), [], False
    with open(path, encoding="utf-8", errors="ignore") as File:
        for Line in File:
            Raw = Line.strip()
            Clean = Raw.lstrip("/")
            if not Clean:
                continue
            if Clean != Raw or Clean in Seen:
                IsDirty = True
                if Clean in Seen:
                    continue
            Seen.add(Clean)
            Lines.append(Clean)
    if not IsDirty or not Lines:
        return path
    Normalized = os.path.join(context.bin, f"wordlist_{Safe(target)}.txt")
    with open(Normalized, "w", encoding="utf-8") as File:
        File.write("\n".join(Lines) + "\n")
    return Normalized


def Safe(host: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)
