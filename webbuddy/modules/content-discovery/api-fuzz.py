import json
import os
import subprocess

import webbuddy.core.helpers as helpers
from webbuddy.sdk import Asset, Context, Module, wordlist

ENDPOINTS_NAME = "api-endpoints.txt"
ENDPOINTS_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/api-endpoints.txt"
OBJECTS_NAME = "api-objects.txt"
OBJECTS_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/objects.txt"

MAX_ENDPOINTS_FOR_OBJECTS = 15
# 400 kept: frameworks 400 real routes on bad params
INTERESTING = {200, 201, 204, 301, 302, 303, 307, 308, 400, 401, 403, 405, 500}
MATCH_CODES = ",".join(str(Code) for Code in sorted(INTERESTING))


@Module(dependencies=["http-probe"], tools=["ffuf"],
        description="Fuzzes API routes (api-endpoints.txt), then fuzzes discovered routes one level deeper with api-objects.txt")
def ApiFuzz(target: str, context: Context) -> list:
    EndpointsWordlist = wordlist.Fetch(ENDPOINTS_URL, ENDPOINTS_NAME)
    if not EndpointsWordlist:
        context.Log("api-fuzz: api-endpoints.txt unavailable (no network and no cached/user copy)")
        return []

    BaseUrl = (target if target.startswith("http") else f"https://{target}").rstrip("/")

    Endpoints = RunFfuf(f"{BaseUrl}/FUZZ", EndpointsWordlist, context, f"ep_{Safe(target)}")
    if not Endpoints:
        return []

    Assets = [MakeAsset(Result, target) for Result in Endpoints]

    ObjectsWordlist = wordlist.Fetch(OBJECTS_URL, OBJECTS_NAME)
    if not ObjectsWordlist:
        context.Log("api-fuzz: api-objects.txt unavailable, skipping the object-level pass")
        return Assets

    for Result in Endpoints[:MAX_ENDPOINTS_FOR_OBJECTS]:
        EndpointUrl = Result["url"].rstrip("/")
        Objects = RunFfuf(f"{EndpointUrl}/FUZZ", ObjectsWordlist, context, f"obj_{Safe(EndpointUrl)}")
        Assets += [MakeAsset(Object, target) for Object in Objects]

    return Assets


def RunFfuf(url: str, wordlistPath: str, context: Context, label: str) -> list[dict]:
    OutputFile = os.path.join(context.bin, f"ffuf_api_{label}.json")
    if os.path.isfile(OutputFile):
        os.remove(OutputFile)
    Command = ["ffuf", "-u", url, "-w", wordlistPath, "-ac", "-r",
               "-mc", MATCH_CODES, "-t", "40", "-rate", "50", "-timeout", "10",
               "-se", "-noninteractive", "-s", "-o", OutputFile, "-of", "json"]
    if context.rate > 0:
        Command += ["-p", str(context.rate)]

    with open(os.path.join(context.bin, f"ffuf_api_{label}.log"), "w") as File:
        try:
            helpers.RunTool(Command, File, name="ffuf", timeout=600, stderr=subprocess.STDOUT)
        except TimeoutError:
            pass

    return Parse(OutputFile)


def Parse(path: str) -> list[dict]:
    if not os.path.isfile(path):
        return []
    try:
        with open(path) as File:
            Results = (json.load(File) or {}).get("results") or []
    except (json.JSONDecodeError, OSError, AttributeError):
        return []
    Results = [Result for Result in Results if isinstance(Result, dict) and Result.get("url")]
    if not Results:
        return []

    # Soft-404: most hits share one length
    if len(Results) > 100:
        Lengths = [Result.get("length", 0) for Result in Results]
        Common = max(set(Lengths), key=Lengths.count)
        if Lengths.count(Common) / len(Lengths) >= 0.8:
            return []

    return [Result for Result in Results if Result.get("status", 0) in INTERESTING]


def MakeAsset(result: dict, target: str) -> Asset:
    return Asset(
        result["url"], "api_endpoint", source=target, module="api-fuzz",
        metadata={"status": result.get("status", 0), "length": result.get("length", 0)},
    )


def Safe(value: str) -> str:
    return "".join(Character if Character.isalnum() or Character in ".-" else "_" for Character in value)
