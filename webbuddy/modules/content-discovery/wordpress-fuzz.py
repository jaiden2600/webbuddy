import json
import os
import subprocess

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, wordlist

WORDLIST = os.path.expanduser("~/.webbuddy/wordlists/wordpress.fuzz.txt")
DEFAULT_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/CMS/wordpress.fuzz.txt"
DEFAULT_NAME = "wordpress.fuzz.txt"
INTERESTING = {200, 204, 301, 302, 303, 307, 308, 401, 403, 405, 500}
MATCH_CODES = ",".join(str(Code) for Code in sorted(INTERESTING))


@Module(dependencies=["http-probe"], tools=["ffuf"],
        description="Fuzzes each host with SecLists' WordPress wordlist using ffuf (wildcard aware)")
def WordpressFuzz(target: str, context: Context) -> list:
    Wordlist = WORDLIST if os.path.isfile(WORDLIST) else wordlist.Fetch(DEFAULT_URL, DEFAULT_NAME)
    if not Wordlist:
        context.Log("wordpress-fuzz: no wordlist (place ~/.webbuddy/wordlists/wordpress.fuzz.txt "
                    "or allow network fetch)")
        return []

    BaseUrl = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    OutputFile = os.path.join(context.bin, f"ffuf_wp_{Safe(target)}.json")
    if os.path.isfile(OutputFile):
        os.remove(OutputFile)
    Command = ["ffuf", "-u", f"{BaseUrl}/FUZZ", "-w", Wordlist, "-ac", "-r",
               "-mc", MATCH_CODES, "-t", "40", "-rate", "50", "-timeout", "10",
               "-se", "-noninteractive", "-s", "-o", OutputFile, "-of", "json"]
    if context.rate > 0:
        Command += ["-p", str(context.rate)]

    with open(os.path.join(context.bin, f"ffuf_wp_{Safe(target)}.log"), "w") as File:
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
        Assets.append(Asset(Url, "url", source=target, module="wordpress-fuzz",
                            metadata={"status": Status, "length": Result.get("length", 0)}))
    return Assets


def Safe(host: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)
