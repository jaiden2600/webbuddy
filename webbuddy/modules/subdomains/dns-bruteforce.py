import json
import os

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module, wordlist

WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"
WORDLIST_NAME = "subdomains-top1million-5000.txt"
MAX_WORDS = 2000

FALLBACK = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin", "portal",
    "vpn", "remote", "app", "apps", "cdn", "static", "assets", "img", "images",
    "blog", "shop", "store", "support", "help", "docs", "status", "beta",
    "demo", "dashboard", "auth", "login", "sso", "internal", "intranet",
    "git", "gitlab", "jenkins", "ci", "monitor", "grafana", "kibana", "smtp",
]


@Module(batch=True, tools=["dnsx"],
        description="Enumerates subdomains by resolving common prefixes against each target domain via dnsx")
def DnsBruteforce(targets: list[str], context: Context) -> list[Asset]:
    Domains = sorted({Domain for Domain in (RootDomain(Target) for Target in targets) if Domain})
    if not Domains:
        return []

    Words = LoadWords()
    Assets, Seen = [], set()
    for Domain in Domains:
        Assets += Resolve(context, Domain, [f"{Word}.{Domain}" for Word in Words], Seen)
    return Assets


def Resolve(context: Context, domain: str, candidates: list[str], seen: set) -> list[Asset]:
    # dnsx -wd takes a single domain, so one run per domain
    FileTag = domain.replace(".", "_")
    InputFile = context.WriteList(candidates, f"dns_bruteforce_{FileTag}_input.txt")
    OutputFile = os.path.join(context.bin, f"dns_bruteforce_{FileTag}.jsonl")
    Command = ["dnsx", "-l", InputFile, "-a", "-json", "-o", OutputFile, "-wd", domain,
               "-rl", "300", "-t", "100", "-retry", "1", "-silent"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    with open(os.path.join(context.bin, f"RAW_dns_bruteforce_{FileTag}.txt"), "w") as File:
        RunTool(Command, File, name="dnsx", timeout=900)
    return Parse(OutputFile, seen)


def LoadWords() -> list[str]:
    Path = wordlist.Fetch(WORDLIST_URL, WORDLIST_NAME)
    if not Path:
        return FALLBACK
    Words = []
    try:
        with open(Path, errors="ignore") as File:
            for Line in File:
                Word = Line.strip()
                if Word:
                    Words.append(Word)
                if len(Words) >= MAX_WORDS:
                    break
    except OSError:
        return FALLBACK
    return Words or FALLBACK


def Parse(path: str, seen: set) -> list[Asset]:
    if not os.path.isfile(path):
        return []
    Assets = []
    with open(path, errors="ignore") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
            except json.JSONDecodeError:
                continue
            Host = (Record.get("host") or "").strip().rstrip(".").lower()
            # Older dnsx also emits NXDOMAIN hosts
            if Host and Record.get("a") and Host not in seen:
                seen.add(Host)
                Assets.append(Asset(Host, "subdomain", module="dns-bruteforce"))
    return Assets


def RootDomain(target: str) -> str | None:
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    Parts = [Part for Part in Host.split(".") if Part]
    # IPs have no root domain
    if len(Parts) < 2 or Parts[-1].isdigit():
        return None
    return ".".join(Parts[-2:])
