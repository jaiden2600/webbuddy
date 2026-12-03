import json
import os

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module, wordlist

PERMUTATIONS_NAME = "permutations-list.txt"
PERMUTATIONS_URL = ("https://gist.githubusercontent.com/six2dez/ffc2b14d283e8f8eff6ac83e20a3c4b4/"
                    "raw/8f9fa10e35ddc5f3ef4496b72da5c5cad3f230bf/permutations_list.txt")

FALLBACK_AFFIXES = [
    "dev", "test", "stage", "staging", "qa", "uat", "new", "old", "beta",
    "internal", "int", "corp", "backup", "bak", "v1", "v2", "api", "admin",
]
MAX_BASE_WORDS = 30
MAX_AFFIXES = 150
MAX_CANDIDATES = 3000


@Module(batch=True, dependencies=["subdomains-passive"], tools=["dnsx"],
        description="Generates DNS permutations from known subdomains (six2dez wordlist) and resolves them via dnsx")
def DnsPermutations(targets: list[str], context: Context) -> list[Asset]:
    BaseHosts = BaseWords(targets)
    if not BaseHosts:
        return []

    Affixes = LoadAffixes(context)

    # Grouped by parent domain for dnsx -wd
    CandidatesByDomain: dict[str, set[str]] = {}
    for Host in BaseHosts[:MAX_BASE_WORDS]:
        Label, Domain = Host.split(".", 1)
        Candidates = CandidatesByDomain.setdefault(Domain, set())
        for Affix in Affixes:
            Candidates.add(f"{Label}-{Affix}.{Domain}")
            Candidates.add(f"{Affix}-{Label}.{Domain}")
            Candidates.add(f"{Affix}.{Domain}")
        for Number in range(1, 4):
            Candidates.add(f"{Label}{Number}.{Domain}")
        if sum(len(Group) for Group in CandidatesByDomain.values()) >= MAX_CANDIDATES:
            break

    Assets, Seen = [], set()
    for Domain, Candidates in sorted(CandidatesByDomain.items()):
        Assets += Resolve(context, Domain, sorted(Candidates), Seen)
    return Assets


def Resolve(context: Context, domain: str, candidates: list[str], seen: set) -> list[Asset]:
    # dnsx -wd takes a single domain, so one run per domain
    FileTag = domain.replace(".", "_")
    InputFile = context.WriteList(candidates, f"dns_permutations_{FileTag}_input.txt")
    OutputFile = os.path.join(context.bin, f"dns_permutations_{FileTag}.jsonl")
    Command = ["dnsx", "-l", InputFile, "-a", "-json", "-o", OutputFile, "-wd", domain,
               "-rl", "300", "-t", "100", "-retry", "1", "-silent"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    with open(os.path.join(context.bin, f"RAW_dns_permutations_{FileTag}.txt"), "w") as File:
        RunTool(Command, File, name="dnsx", timeout=900)
    return Parse(OutputFile, seen)


def LoadAffixes(context: Context) -> list[str]:
    Path = wordlist.Fetch(PERMUTATIONS_URL, PERMUTATIONS_NAME)
    if not Path:
        context.Log("dns-permutations: using built-in affixes (permutations-list.txt unavailable)")
        return FALLBACK_AFFIXES

    Affixes = []
    try:
        with open(Path, errors="ignore") as File:
            for Line in File:
                Word = Line.strip()
                if Word and not Word.startswith("#"):
                    Affixes.append(Word)
    except OSError:
        return FALLBACK_AFFIXES
    return Affixes[:MAX_AFFIXES] or FALLBACK_AFFIXES


def BaseWords(targets: list[str]) -> list[str]:
    # Subdomains only; permuting an apex would guess TLD-level names
    Hosts = {}
    for Target in targets:
        Host = Target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower().rstrip(".")
        if Host.startswith("*."):
            Host = Host[2:]
        Parts = Host.split(".")
        if len(Parts) >= 3 and all(Parts) and not Parts[-1].isdigit():
            Hosts[Host] = True
    return list(Hosts)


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
                Assets.append(Asset(Host, "subdomain", module="dns-permutations"))
    return Assets
