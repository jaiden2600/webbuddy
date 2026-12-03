# Wordlist fetch + cache under ~/.webbuddy/wordlists; per-name locks so
# concurrent workers download once

import json
import os
import threading
import urllib.request

from webbuddy.core.helpers import CountLines, Info, Warn

WORDLISTS_DIRECTORY = os.path.expanduser("~/.webbuddy/wordlists")
USER_AGENT = "Mozilla/5.0 (compatible; Web Buddy)"

FETCH_LOCKS: dict = {}
FETCH_LOCKS_GUARD = threading.Lock()

# Announce each wordlist once per run
ANNOUNCED: set = set()
ANNOUNCE_GUARD = threading.Lock()

JSON_CACHE: dict = {}


def LockFor(key: str) -> threading.Lock:
    with FETCH_LOCKS_GUARD:
        return FETCH_LOCKS.setdefault(key, threading.Lock())


def Announce(key: str, message: str) -> None:
    with ANNOUNCE_GUARD:
        if key in ANNOUNCED:
            return
        ANNOUNCED.add(key)
    Info(message)


def IsCached(path: str) -> bool:
    return os.path.isfile(path) and os.path.getsize(path) > 0


def Fetch(url: str, name: str, timeout: int = 60) -> str | None:
    Path = os.path.join(WORDLISTS_DIRECTORY, name)
    if IsCached(Path):
        Announce(name, f"Wordlist '{name}' loaded ({CountLines(Path)} lines) -> {Path}")
        return Path

    with LockFor(name):
        if IsCached(Path):
            Announce(name, f"Wordlist '{name}' loaded ({CountLines(Path)} lines) -> {Path}")
            return Path

        os.makedirs(WORDLISTS_DIRECTORY, exist_ok=True)
        try:
            Prepared = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(Prepared, timeout=timeout) as Response:
                Data = Response.read()
        except Exception as Error:
            Warn(f"Wordlist '{name}' fetch failed from {url}: {Error}")
            return None

        Temporary = Path + ".tmp"
        with open(Temporary, "wb") as File:
            File.write(Data)
        os.replace(Temporary, Path)
        Announce(name, f"Wordlist '{name}' downloaded ({CountLines(Path)} lines) from {url} -> {Path}")
        return Path


def FetchJson(url: str, timeout: int = 20):
    if url in JSON_CACHE:
        return JSON_CACHE[url]

    with LockFor("json:" + url):
        if url in JSON_CACHE:
            return JSON_CACHE[url]
        try:
            Prepared = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(Prepared, timeout=timeout) as Response:
                Data = json.loads(Response.read().decode(errors="ignore"))
        except Exception as Error:
            Warn(f"JSON fetch failed from {url}: {Error}")
            return None
        Count = len(Data) if isinstance(Data, (list, dict)) else 1
        Announce("json:" + url, f"Fetched JSON ({Count} entries) from {url}")
        JSON_CACHE[url] = Data
        return Data
