import json
import os
import subprocess

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, wordlist

WORDLIST = os.path.expanduser("~/.webbuddy/wordlists/subdomains-top1million-5000.txt")
DEFAULT_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/DNS/subdomains-top1million-5000.txt"
DEFAULT_NAME = "subdomains-top1million-5000.txt"


@Module(batch=True, tools=["ffuf"],
        description="Fuzzes subdomains with ffuf (FUZZ.<domain>) using SecLists' top-5000 DNS list (wildcard/rate-limit aware)")
def SubdomainsActive(targets: list[str], context: Context) -> list[Asset]:
    Wordlist = WORDLIST if os.path.isfile(WORDLIST) else wordlist.Fetch(DEFAULT_URL, DEFAULT_NAME)
    if not Wordlist:
        context.Log("subdomains-active: no wordlist (place ~/.webbuddy/wordlists/subdomains-top1million-5000.txt "
                    "or allow network fetch)")
        return []

    Assets, Seen = [], set()
    for Root in dict.fromkeys(Target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower().lstrip("*.")
                              for Target in targets):
        # Needs a domain, not an IP
        if "." not in Root or Root.rsplit(".", 1)[-1].isdigit():
            continue
        Assets += FuzzRoot(Root, Wordlist, context, Seen)
    return Assets


def FuzzRoot(root: str, path: str, context: Context, seen: set) -> list[Asset]:
    OutputFile = os.path.join(context.bin, f"ffuf_subs_{Safe(root)}.json")
    # -mc all: any response means it resolved; -ac handles wildcard DNS
    # No -se: connection errors are expected
    Command = ["ffuf", "-w", f"{path}:FUZZ", "-u", f"https://FUZZ.{root}", "-ac", "-mc", "all",
               "-t", "40", "-rate", "50", "-timeout", "10", "-noninteractive", "-s",
               "-o", OutputFile, "-of", "json"]
    if context.rate > 0:
        Command += ["-p", str(context.rate)]

    with open(os.path.join(context.bin, f"ffuf_subs_{Safe(root)}.log"), "w") as File:
        try:
            helpers.RunTool(Command, File, name="ffuf", timeout=900, stderr=subprocess.STDOUT)
        except TimeoutError:
            # Keep partial results
            pass

    return Parse(OutputFile, root, seen)


def Parse(path: str, root: str, seen: set) -> list[Asset]:
    if not os.path.isfile(path):
        return []
    try:
        with open(path) as File:
            Results = (json.load(File) or {}).get("results") or []
    except (ValueError, OSError):
        return []
    if not Results:
        return []

    # Wildcard DNS / catch-all: most hits share one content length
    if len(Results) > 100:
        Lengths = [Result.get("length", 0) for Result in Results]
        Common = max(set(Lengths), key=Lengths.count)
        if Lengths.count(Common) / len(Lengths) >= 0.8:
            return []
    # Rate-limited: majority 429s
    Statuses = [Result.get("status", 0) for Result in Results]
    if Statuses.count(429) / len(Statuses) > 0.5:
        return []

    Assets = []
    for Result in Results:
        Word = (Result.get("input") or {}).get("FUZZ") or ""
        Host = f"{Word}.{root}".lower() if Word else (Result.get("host") or "").lower()
        if Host and Host not in seen:
            seen.add(Host)
            Assets.append(Asset(Host, "subdomain", module="subdomains-active"))
    return Assets


def Safe(host: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)
