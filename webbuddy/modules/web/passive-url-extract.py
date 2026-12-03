import asyncio
import ipaddress
import json
import os
import re
import time
import urllib.parse

import aiohttp
import yaml

from webbuddy.sdk import Asset, Context, Module

KEYS_FILE = os.path.expanduser("~/.webbuddy/keys.yaml")
USER_AGENT = "Mozilla/5.0 (compatible; Web Buddy)"
MAX_ALIENVAULT_PAGES = 100
MAX_URLSCAN_PAGES = 25
MAX_COMMONCRAWL_PAGES = 20
# Second-level labels that are public suffixes under a ccTLD
SECOND_LEVEL_SUFFIXES = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic"}


@Module(batch=True,
        description="Passive URL discovery via wayback, commoncrawl, alienvault, virustotal, urlscan (urlfinder + gau sources)")
def PassiveUrlExtract(targets: list[str], context: Context) -> list:
    Roots = RootDomains(targets)
    if not Roots:
        return []
    Keys = LoadKeys()
    Urls = asyncio.run(Collect(Roots, Keys, context.concurrency, context.http or {}))

    Assets = []
    for Url in dict.fromkeys(Urls):
        try:
            Host = urllib.parse.urlparse(Url if "://" in Url else "http://" + Url).hostname or ""
        except ValueError:
            continue
        Assets.append(Asset(Url, "url", source=Host.lower(), module="passive-url-extract"))
    return Assets


def RootDomains(targets: list[str]) -> list[str]:
    # Registrable roots, so *.root covers subdomains
    Roots = set()
    for Target in targets:
        try:
            Host = urllib.parse.urlparse(Target if "://" in Target else "http://" + Target).hostname or Target
        except ValueError:
            continue
        Host = Host.lower().lstrip("*.").rstrip(".")
        if not Host or IsIpAddress(Host):
            continue
        Parts = Host.split(".")
        Size = 3 if len(Parts) >= 3 and len(Parts[-1]) == 2 and Parts[-2] in SECOND_LEVEL_SUFFIXES else 2
        Roots.add(".".join(Parts[-Size:]))
    return sorted(Roots)


def IsIpAddress(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def LoadKeys() -> dict:
    if not os.path.isfile(KEYS_FILE):
        return {}
    try:
        with open(KEYS_FILE) as File:
            Data = yaml.safe_load(File) or {}
    except (OSError, yaml.YAMLError):
        return {}
    if not isinstance(Data, dict):
        return {}
    return {Key: (Value if isinstance(Value, list) else [Value]) for Key, Value in Data.items() if Value}


def RootRegex(root: str) -> re.Pattern:
    # Host must end in the root domain
    return re.compile(r"^(?:https?://)?(?:[a-zA-Z0-9-]+\.)*"
                      + re.escape(root) + r"(?::\d+)?(?:[/?#].*)?$", re.IGNORECASE)


async def Collect(roots: list[str], keys: dict, concurrency: int, config: dict) -> list[str]:
    # Proxy and TLS only; target session headers/cookies would leak to third parties
    Timeout = aiohttp.ClientTimeout(total=90)
    Connector = aiohttp.TCPConnector(limit=max(4, concurrency // 4),
                                     ssl=False if config.get("insecure") else True)
    Proxy = config.get("proxy") or None
    Urls = []
    async with aiohttp.ClientSession(timeout=Timeout, connector=Connector,
                                     headers={"User-Agent": USER_AGENT, "Accept": "*/*"}) as Session:
        Tasks = []
        for Root in roots:
            Pattern = RootRegex(Root)
            Tasks.append(Wayback(Session, Proxy, Root, Pattern))
            Tasks.append(AlienVault(Session, Proxy, Root, Pattern))
            Tasks.append(CommonCrawl(Session, Proxy, Root, Pattern))
            for Key in keys.get("virustotal", []):
                Tasks.append(VirusTotal(Session, Proxy, Root, Pattern, Key))
            # Keyless urlscan works too, just rate-limited
            for Key in (keys.get("urlscan") or [None]):
                Tasks.append(UrlScan(Session, Proxy, Root, Pattern, Key))
        for Result in await asyncio.gather(*Tasks, return_exceptions=True):
            if isinstance(Result, list):
                Urls.extend(Result)
    return Urls


def Unquote(value: str) -> str:
    # Archives hold multiply-encoded URLs
    Current = value
    for Attempt in range(3):
        Decoded = urllib.parse.unquote(Current)
        if Decoded == Current:
            break
        Current = Decoded
    return Current


async def Wayback(session: aiohttp.ClientSession, proxy: str | None, root: str, pattern: re.Pattern) -> list[str]:
    Url = (f"http://web.archive.org/cdx/search/cdx?url=*.{root}/*"
           "&output=txt&fl=original&collapse=urlkey")
    try:
        async with session.get(Url, proxy=proxy) as Response:
            Text = await Response.text(errors="ignore")
    except Exception:
        return []
    Urls = []
    for Line in Text.splitlines():
        Line = Unquote(Line.strip())
        if Line:
            Urls += pattern.findall(Line)
    return Urls


async def AlienVault(session: aiohttp.ClientSession, proxy: str | None, root: str, pattern: re.Pattern) -> list[str]:
    Urls = []
    for Page in range(1, MAX_ALIENVAULT_PAGES + 1):
        Url = f"https://otx.alienvault.com/api/v1/indicators/domain/{root}/url_list?page={Page}"
        try:
            async with session.get(Url, proxy=proxy) as Response:
                Data = await Response.json(content_type=None)
        except Exception:
            break
        if not isinstance(Data, dict):
            break
        for Record in (Data.get("url_list") or []):
            if isinstance(Record, dict):
                Urls += pattern.findall(Record.get("url") or "")
        if not Data.get("has_next"):
            break
    return Urls


async def CommonCrawl(session: aiohttp.ClientSession, proxy: str | None, root: str, pattern: re.Pattern) -> list[str]:
    try:
        async with session.get("https://index.commoncrawl.org/collinfo.json", proxy=proxy) as Response:
            Indexes = await Response.json(content_type=None)
    except Exception:
        return []
    if not isinstance(Indexes, list):
        return []

    # Newest index of each of the last five years
    Year = time.gmtime().tm_year
    Chosen = []
    for Candidate in range(Year, Year - 5, -1):
        for Index in Indexes:
            if isinstance(Index, dict) and str(Candidate) in (Index.get("id") or ""):
                Chosen.append(Index.get("cdx-api"))
                break

    Urls = []
    for Api in Chosen:
        if Api:
            Urls += await CommonCrawlIndex(session, proxy, Api, root, pattern)
    return Urls


async def CommonCrawlIndex(session: aiohttp.ClientSession, proxy: str | None, api: str, root: str,
                           pattern: re.Pattern) -> list[str]:
    # Plain queries return only the first page
    Base = f"{api}?url=*.{root}&output=json&fl=url"
    try:
        async with session.get(f"{Base}&showNumPages=true", proxy=proxy) as Response:
            Summary = await Response.json(content_type=None)
    except Exception:
        return []
    Pages = Summary.get("pages", 0) if isinstance(Summary, dict) else 0
    if not isinstance(Pages, int) or Pages <= 0:
        return []

    Urls = []
    for Page in range(min(Pages, MAX_COMMONCRAWL_PAGES)):
        try:
            async with session.get(f"{Base}&page={Page}", proxy=proxy) as Response:
                Text = await Response.text(errors="ignore")
        except Exception:
            continue
        for Line in Text.splitlines():
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
                Url = (Record.get("url") or "") if isinstance(Record, dict) else ""
            except json.JSONDecodeError:
                Url = Unquote(Line)
            Urls += pattern.findall(Url)
    return Urls


async def VirusTotal(session: aiohttp.ClientSession, proxy: str | None, root: str, pattern: re.Pattern,
                     key: str) -> list[str]:
    Url = "https://www.virustotal.com/vtapi/v2/domain/report?" + urllib.parse.urlencode({"apikey": key, "domain": root})
    try:
        async with session.get(Url, proxy=proxy) as Response:
            Data = await Response.json(content_type=None)
    except Exception:
        return []
    if not isinstance(Data, dict):
        return []
    Urls = []
    for Detected in (Data.get("detected_urls") or []):
        if isinstance(Detected, dict):
            Urls += pattern.findall(Detected.get("url") or "")
    for Subdomain in (Data.get("subdomains") or []):
        if isinstance(Subdomain, str):
            Urls += pattern.findall(Subdomain)
    for Undetected in (Data.get("undetected_urls") or []):
        if isinstance(Undetected, list) and Undetected and isinstance(Undetected[0], str):
            Urls += pattern.findall(Undetected[0])
    return Urls


async def UrlScan(session: aiohttp.ClientSession, proxy: str | None, root: str, pattern: re.Pattern,
                  key: str | None) -> list[str]:
    # Keyless queries cap size at 100
    Urls = []
    After = ""
    Headers = {"API-Key": key} if key else {}
    Size = "10000" if key else "100"
    for Page in range(MAX_URLSCAN_PAGES):
        Parameters = {"q": f"domain:{root}", "size": Size}
        if After:
            Parameters["search_after"] = After
        Url = "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(Parameters)
        try:
            async with session.get(Url, headers=Headers, proxy=proxy) as Response:
                if Response.status == 429:
                    break
                Data = await Response.json(content_type=None)
        except Exception:
            break
        if not isinstance(Data, dict):
            break
        Results = [Item for Item in (Data.get("results") or []) if isinstance(Item, dict)]
        for Item in Results:
            Urls += pattern.findall((Item.get("page") or {}).get("url") or "")
        if not Results or not Results[-1].get("sort") or not Data.get("has_more"):
            break
        After = ",".join(str(Value) for Value in Results[-1]["sort"])
    return Urls
