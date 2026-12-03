import asyncio
import ipaddress
import re
import socket

import aiohttp

from webbuddy.sdk import Asset, Context, Finding, Module, wordlist

WORDLIST_URL = "https://raw.githubusercontent.com/koaj/aws-s3-bucket-wordlist/master/list.txt"
WORDLIST_NAME = "s3-bucket-mutations.txt"
USER_AGENT = "Mozilla/5.0"

S3_MARKER = "<ListBucketResult"
AZURE_MARKER = "<EnumerationResults"
NAME_REGEX = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
# Mutations when the wordlist is unreachable
SUFFIXES = ("dev", "prod", "staging", "test", "backup", "backups", "assets",
            "static", "media", "uploads", "data", "files", "public", "private")
# Second-level labels that are public suffixes under a ccTLD
SECOND_LEVEL_SUFFIXES = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic"}


# Classifiers map (status, body) to "open", "exists", "protected", "disabled" or None
def S3Style(status: int, body: str) -> str | None:
    if status == 200:
        return "open" if S3_MARKER in body else "exists"
    if status == 403:
        return "protected"
    return None


def AzureContainer(status: int, body: str) -> str | None:
    if status == 200 and AZURE_MARKER in body:
        return "open"
    # Account exists, listing denied
    if status in (400, 409):
        return "exists"
    if status == 403:
        return "protected"
    return None


def AzureAccount(status: int, body: str) -> str | None:
    # Any answer means the account name is taken
    if not status or status == 404:
        return None
    return "exists"


def FirebaseDatabase(status: int, body: str) -> str | None:
    if status == 200:
        return "open"
    if status == 401:
        return "protected"
    if status in (402, 423):
        return "disabled"
    return None


def Appspot(status: int, body: str) -> str | None:
    if not status or status == 404:
        return None
    if 500 <= status < 600 or status in (200, 302):
        return "exists"
    return None


def Reachable(status: int, body: str) -> str | None:
    return "exists" if status and status != 404 else None


def AzureStorageName(name: str) -> bool:
    return 3 <= len(name) <= 24 and bool(re.fullmatch(r"[a-z0-9]+", name))


def VaultName(name: str) -> bool:
    return 3 <= len(name) <= 24 and bool(re.fullmatch(r"[a-z][a-z0-9-]+", name))


def NoDot(name: str) -> bool:
    return "." not in name


# (provider, service, kind, mode, template, classifier, name filter)
# "http" classifies the response; "dns" counts a resolve as "exists"
PROVIDERS = [
    ("aws",          "bucket",            "bucket",         "http", "https://{}.s3.amazonaws.com",                                   S3Style,          None),
    ("gcp",          "bucket",            "bucket",         "http", "https://storage.googleapis.com/{}",                             S3Style,          None),
    ("digitalocean", "bucket",            "bucket",         "http", "https://{}.nyc3.digitaloceanspaces.com",                        S3Style,          None),
    ("azure",        "blob storage",      "bucket",         "http", "https://{}.blob.core.windows.net/?restype=container&comp=list", AzureContainer,   AzureStorageName),
    ("azure",        "file storage",      "cloud_resource", "http", "https://{}.file.core.windows.net/",                             AzureAccount,     AzureStorageName),
    ("azure",        "queue storage",     "cloud_resource", "http", "https://{}.queue.core.windows.net/",                            AzureAccount,     AzureStorageName),
    ("azure",        "table storage",     "cloud_resource", "http", "https://{}.table.core.windows.net/",                            AzureAccount,     AzureStorageName),
    ("azure",        "Key Vault",         "cloud_resource", "dns",  "{}.vault.azure.net",                                            None,             VaultName),
    ("azure",        "App Service",       "cloud_resource", "dns",  "{}.azurewebsites.net",                                          None,             None),
    ("azure",        "App Service (SCM)", "cloud_resource", "dns",  "{}.scm.azurewebsites.net",                                      None,             None),
    ("azure",        "SQL database",      "cloud_resource", "dns",  "{}.database.windows.net",                                       None,             None),
    ("gcp",          "App Engine",        "cloud_resource", "http", "https://{}.appspot.com",                                        Appspot,          NoDot),
    ("gcp",          "Firebase RTDB",     "cloud_resource", "http", "https://{}.firebaseio.com/.json",                               FirebaseDatabase, NoDot),
    ("gcp",          "Firebase Hosting",  "cloud_resource", "http", "https://{}.firebaseapp.com",                                    Reachable,        NoDot),
]


@Module(batch=True,
        description="Discovers cloud storage + services across AWS/GCP/Azure/DO (buckets, Azure storage/vault/webapps/SQL, GCP App Engine/Firebase)")
def CloudEnum(targets: list[str], context: Context) -> list:
    Keywords = BucketKeywords(targets, context)
    if not Keywords:
        return []

    Mutations = LoadMutations()
    Hits = asyncio.run(CheckAll(Keywords, Mutations, context.concurrency, context.http or {}))

    Results = []
    for Provider, Service, Kind, State, Reference in dict.fromkeys(Hits):
        Results.append(Asset(Reference, Kind, module="cloud-enum",
                             metadata={"provider": Provider, "service": Service, "state": State}))
        if State == "open":
            Results.append(Finding(f"World-readable {Provider} {Service}", Reference,
                                   severity="high", module="cloud-enum",
                                   evidence=f"Open cloud storage ({Provider} {Service}) allows unauthenticated access: {Reference}"))
    return Results


def BucketKeywords(targets: list[str], context: Context) -> list[str]:
    # Registered-domain label plus dashed host names; bare first labels are too generic
    Keywords: set = set()
    for Host in list(targets) + context.Assets(kind="subdomain"):
        Clean = Host.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower().lstrip("*.").rstrip(".")
        Labels = [Label for Label in Clean.split(".") if Label]
        if len(Labels) < 2 or IsIpAddress(Clean):
            continue
        Size = 3 if len(Labels) >= 3 and len(Labels[-1]) == 2 and Labels[-2] in SECOND_LEVEL_SUFFIXES else 2
        if len(Labels) < Size:
            continue
        Keywords.add(Labels[-Size])
        Keywords.add("-".join(Labels[:-(Size - 1)]))
    return sorted(Keywords)


def IsIpAddress(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def LoadMutations() -> list[str]:
    Path = wordlist.Fetch(WORDLIST_URL, WORDLIST_NAME)
    if not Path:
        return list(SUFFIXES)
    try:
        with open(Path, errors="ignore") as File:
            Mutations = [Line.strip().lower() for Line in File if Line.strip() and not Line.startswith("#")]
    except OSError:
        return list(SUFFIXES)
    return list(dict.fromkeys(Mutations)) or list(SUFFIXES)


def Candidates(keywords: list[str], mutations: list[str]):
    # Lazy: keywords x mutations is too large to hold
    for Keyword in keywords:
        yield Keyword
        for Mutation in mutations:
            for Separator in ("", "-"):
                yield f"{Keyword}{Separator}{Mutation}"
                yield f"{Mutation}{Separator}{Keyword}"


def Jobs(keywords: list[str], mutations: list[str]):
    for Name in Candidates(keywords, mutations):
        if not NAME_REGEX.fullmatch(Name):
            continue
        for Spec in PROVIDERS:
            if Spec[6] is None or Spec[6](Name):
                yield Name, Spec


async def CheckAll(keywords: list[str], mutations: list[str], concurrency: int, config: dict) -> list[tuple]:
    # Third-party endpoints: proxy and TLS only, never target session headers/cookies
    Workers = max(1, concurrency)
    Connector = aiohttp.TCPConnector(limit=Workers, ssl=False if config.get("insecure") else True)
    Timeout = aiohttp.ClientTimeout(total=10)
    Proxy = config.get("proxy") or None
    Pending = Jobs(keywords, mutations)
    Hits = []

    async with aiohttp.ClientSession(connector=Connector, timeout=Timeout,
                                     headers={"User-Agent": USER_AGENT}) as Session:
        async def Worker() -> None:
            for Name, Spec in Pending:
                Hit = await CheckOne(Session, Name, Spec, Proxy)
                if Hit:
                    Hits.append(Hit)

        await asyncio.gather(*(Worker() for Index in range(Workers)), return_exceptions=True)
    return Hits


async def CheckOne(session: aiohttp.ClientSession, name: str, spec: tuple, proxy: str | None) -> tuple | None:
    Provider, Service, Kind, Mode, Template, Classify, Filter = spec
    Reference = Template.format(name)
    if Mode == "dns":
        State = "exists" if await Resolves(Reference) else None
    else:
        State = await Probe(session, Reference, Classify, proxy)
    if State:
        return (Provider, Service, Kind, State, Reference)
    return None


async def Probe(session: aiohttp.ClientSession, url: str, classify, proxy: str | None) -> str | None:
    try:
        async with session.get(url, proxy=proxy) as Response:
            Body = await Response.text(errors="replace") if Response.status < 400 else ""
            return classify(Response.status, Body)
    except Exception:
        return None


async def Resolves(host: str) -> bool:
    try:
        await asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET)
        return True
    except (OSError, UnicodeError):
        return False
