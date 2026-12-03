import os
import random
import string
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Context, Finding, Module, http, wordlist

WORDLIST_NAME = "burp-parameter-names.txt"
WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/burp-parameter-names.txt"
FALLBACK_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "wordlists", "param-wordlist.txt")
MAX_WORDS = 400
CHUNK_SIZE = 25


@Module(dependencies=["http-probe"],
        description="Actively brute-forces hidden (undocumented) URL parameters via chunked response-diffing")
def HiddenParameterDiscovery(target: str, context: Context) -> list:
    Url = target if target.startswith("http") else f"https://{target}"
    Words = LoadWords()
    if not Words:
        return []

    Baseline = StableBaseline(Url, context.rate)
    if Baseline is None:
        return []

    Chunks = [Words[Index:Index + CHUNK_SIZE] for Index in range(0, len(Words), CHUNK_SIZE)]
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 20))) as Pool:
        Suspects = [Chunk for Chunk, Reason in zip(Chunks, Pool.map(
            lambda chunk: Probe(Url, chunk, Baseline, context.rate), Chunks)) if Reason]
        # Many chunks deviating means the page varies, not the parameters
        if len(Suspects) > max(2, len(Chunks) // 4):
            return []
        Confirmed = []
        Futures = [Pool.submit(Narrow, Url, Chunk, Baseline, context.rate) for Chunk in Suspects]
        for Future in as_completed(Futures):
            try:
                Confirmed += Future.result()
            except Exception:
                continue

    Results = []
    for Name, Reason in Confirmed:
        ParameterUrl = Url + ("&" if "?" in Url else "?") + urllib.parse.urlencode({Name: "test"})
        Results.append(Finding(f"Hidden parameter discovered: {Name}", Url, severity="medium",
                               module="parameter-bruteforce",
                               evidence=f"Detected via {Reason} when {Name} was added to the request"))
        Results.append(Asset(ParameterUrl, "parameter", source=target, module="parameter-bruteforce"))
    return Results


def LoadWords() -> list[str]:
    Path = wordlist.Fetch(WORDLIST_URL, WORDLIST_NAME) or FALLBACK_PATH
    try:
        with open(Path, encoding="utf-8", errors="ignore") as File:
            Words = [Line.strip() for Line in File if Line.strip() and not Line.startswith("#")]
    except OSError:
        return []
    return list(dict.fromkeys(Words))[:MAX_WORDS]


def StableBaseline(url: str, rate: float) -> dict | None:
    # Junk params must all match, else the page is too dynamic
    Samples = [Measure(url, {RandomName(): RandomValue()}, rate) for Index in range(3)]
    if not all(Samples):
        return None
    First = Samples[0]
    if any(Sample["status"] != First["status"] or abs(Sample["length"] - First["length"]) > 5 for Sample in Samples):
        return None
    # Pages echoing the query make reflection meaningless
    return {"status": First["status"], "length": First["length"], "echoes": First["reflected"]}


def Narrow(url: str, chunk: list[str], baseline: dict, rate: float) -> list[tuple[str, str]]:
    # Binary-search the chunk down to the culprit name(s)
    Reason = Probe(url, chunk, baseline, rate)
    if not Reason:
        return []
    if len(chunk) == 1:
        return [(chunk[0], Reason)] if IsConfirmed(url, chunk[0], baseline, rate) else []

    Middle = len(chunk) // 2
    return Narrow(url, chunk[:Middle], baseline, rate) + Narrow(url, chunk[Middle:], baseline, rate)


def Probe(url: str, names: list[str], baseline: dict, rate: float) -> str | None:
    Result = Measure(url, {Name: RandomValue() for Name in names}, rate)
    return Anomaly(Result, baseline) if Result else None


# Repeats for the name, but not for junk names
def IsConfirmed(url: str, name: str, baseline: dict, rate: float) -> bool:
    return (bool(Probe(url, [name], baseline, rate))
            and not any(Probe(url, [RandomName()], baseline, rate) for Index in range(2)))


def Anomaly(result: dict, baseline: dict) -> str | None:
    if result["status"] != baseline["status"]:
        return f"status code change ({baseline['status']} -> {result['status']})"
    if result["reflected"] and not baseline["echoes"]:
        return f"parameter value reflected ({result['reflected']})"
    if abs(result["length"] - baseline["length"]) > max(10, baseline["length"] * 0.02):
        return f"response length change ({baseline['length']} -> {result['length']} bytes)"
    return None


def Measure(url: str, parameters: dict, rate: float) -> dict | None:
    Response = http.Get(url, parameters=parameters, timeout=10, rate=rate)
    if not Response.status:
        return None
    Body = Response.text or ""
    Reflected = next((f"{Name}={Value}" for Name, Value in parameters.items() if Value in Body), "")
    # Length without echoed pairs, so plain echoes don't skew it
    Stripped = Body
    for Name, Value in parameters.items():
        Stripped = Stripped.replace(f"{Name}={Value}", "").replace(Value, "")
    return {"status": Response.status, "length": len(Stripped), "reflected": Reflected}


def RandomName() -> str:
    return "ps" + "".join(random.choices(string.ascii_lowercase, k=6))


def RandomValue() -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
