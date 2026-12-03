import json
import os
import subprocess
import tempfile
import threading

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, wordlist

MANIFEST_URL = "https://raw.githubusercontent.com/assetnote/wordlists/master/data/automated.json"
CDN_BASE = "https://wordlists-cdn.assetnote.io/data/automated/"
FULL_CACHE = "assetnote-apiroutes-full.txt"
TOP_COUNT = 20000
TOP_CACHE = f"assetnote-apiroutes-top{TOP_COUNT}.txt"
# Per-target runs share one trimmed cache file
CACHE_LOCK = threading.Lock()

# 400 kept: frameworks 400 real routes on bad params
INTERESTING = {200, 201, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405, 500}
MATCH_CODES = ",".join(str(Code) for Code in sorted(INTERESTING))


@Module(dependencies=["http-probe"], tools=["ffuf"],
        description="Fuzzes each host for API routes using Assetnote's real-world httparchive apiroutes wordlist")
def FuzzApiEndpoints(target: str, context: Context) -> list:
    with CACHE_LOCK:
        Wordlist = ResolveWordlist()
    if not Wordlist:
        context.Log("api-fuzz-assetnote: wordlist unavailable (no network and no cached/local copy)")
        return []

    BaseUrl = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    OutputFile = os.path.join(context.bin, f"ffuf_api_{Safe(target)}.json")
    if os.path.isfile(OutputFile):
        os.remove(OutputFile)
    Command = ["ffuf", "-u", f"{BaseUrl}/FUZZ", "-w", Wordlist, "-ac", "-r",
               "-mc", MATCH_CODES, "-t", "60", "-rate", "100", "-timeout", "10",
               "-se", "-noninteractive", "-s", "-o", OutputFile, "-of", "json"]
    if context.rate > 0:
        Command += ["-p", str(context.rate)]

    with open(os.path.join(context.bin, f"ffuf_api_{Safe(target)}.log"), "w") as File:
        try:
            helpers.RunTool(Command, File, name="ffuf", timeout=1800, stderr=subprocess.STDOUT)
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
    if len(Results) > 150:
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
        Assets.append(Asset(Url, "api_endpoint", source=target, module="api-fuzz-assetnote",
                            metadata={"status": Status, "length": Result.get("length", 0)}))
    return Assets


def ResolveWordlist() -> str | None:
    UserPath = os.path.join(os.path.expanduser("~/.webbuddy/wordlists"), TOP_CACHE)
    if os.path.isfile(UserPath):
        return UserPath

    CacheDirectory = os.path.join(tempfile.gettempdir(), "webbuddy-wordlists")
    CacheTop = os.path.join(CacheDirectory, TOP_CACHE)
    if os.path.isfile(CacheTop) and os.path.getsize(CacheTop) > 0:
        return CacheTop

    Manifest = wordlist.FetchJson(MANIFEST_URL)
    Entries = Manifest.get("data") if isinstance(Manifest, dict) else None
    Url = None
    for Entry in Entries or []:
        Name = (Entry.get("Filename") or "") if isinstance(Entry, dict) else ""
        if Name.startswith("httparchive_apiroutes_"):
            Url = CDN_BASE + Name
            break
    if not Url:
        return None

    FullPath = wordlist.Fetch(Url, FULL_CACHE)
    if not FullPath:
        return None

    os.makedirs(CacheDirectory, exist_ok=True)
    TemporaryPath = CacheTop + ".tmp"
    with open(FullPath, errors="ignore") as Source, open(TemporaryPath, "w") as Destination:
        for Index, Line in enumerate(Source):
            if Index >= TOP_COUNT:
                break
            Destination.write(Line)
    os.replace(TemporaryPath, CacheTop)
    return CacheTop


def Safe(host: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in host)
