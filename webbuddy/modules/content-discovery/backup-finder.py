import os
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from webbuddy.sdk import Context, Finding, Module, http

EXTENSIONS_PATH = os.path.join(os.path.dirname(__file__), "data", "backup-extensions.txt")
MAX_CANDIDATES = 600

BACKUP_TERMS = ["backup", "bak", "old", "copy", "archive", "dump", "save", "migration"]
DATABASE_TERMS = ["db", "database", "sql", "mysqldump"]
TLDS = {"com", "org", "net", "io", "co", "uk", "de", "fr", "edu", "gov", "info", "biz"}

# Paired with term/date names to keep the candidate count down
CORE_EXTENSIONS = [".zip", ".tar.gz", ".sql", ".sql.gz", ".bak", ".backup", ".old", ".rar", ".7z", ".gz", ".tar"]


def LoadExtensions() -> list[str]:
    try:
        with open(EXTENSIONS_PATH, encoding="utf-8") as File:
            return [Line.strip() for Line in File if Line.strip() and not Line.startswith("#")]
    except OSError:
        return list(CORE_EXTENSIONS)


EXTENSIONS = LoadExtensions()


@Module(dependencies=["http-probe"],
        description="Guesses backup/archive filenames from the domain name and confirms which are exposed")
def BackupFinder(target: str, context: Context) -> list:
    Base = (target if target.startswith("http") else f"https://{target}").rstrip("/")
    Host = urllib.parse.urlparse(Base).hostname or target

    Candidates = BuildCandidates(Host)[:MAX_CANDIDATES]
    Baseline = SoftNotFound(Base, context.rate)

    Findings = []
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 25))) as Pool:
        Futures = {Pool.submit(Probe, f"{Base}/{Name}", Baseline, context.rate): Name for Name in Candidates}
        for Future in as_completed(Futures):
            Name = Futures[Future]
            try:
                Size = Future.result()
            except Exception:
                continue
            if Size is not None:
                Findings.append(Finding(f"Exposed backup file: {Name}", f"{Base}/{Name}", severity="high",
                                        module="backup-finder",
                                        evidence=f"HTTP 200, {Size} bytes, distinct from the soft-404 baseline"))
    return Findings


# Most likely first, so the cap keeps the best guesses
def DomainVariants(host: str) -> list[str]:
    Parts = [Part for Part in host.split(".") if Part and Part not in TLDS]
    Ordered = []
    if Parts:
        Ordered.append(Parts[-1])
        Ordered += Parts
        Ordered += ["-".join(Parts), "_".join(Parts), ".".join(Parts)]
    Ordered += [host.replace(".", "_"), host.replace(".", "-")]
    for First, Second in zip(Parts, Parts[1:]):
        Ordered += [f"{First}-{Second}", f"{First}_{Second}", f"{Second}-{First}", f"{Second}_{First}"]
    return list(dict.fromkeys(Variant for Variant in Ordered if Variant))


def BuildCandidates(host: str) -> list[str]:
    Variants = DomainVariants(host)
    Dates = sorted(DatePatterns())
    Ordered = []

    for Variant in Variants:
        for Extension in EXTENSIONS:
            Ordered.append(f"{Variant}{Extension}")
    for Variant in Variants:
        for Term in BACKUP_TERMS + DATABASE_TERMS:
            for Extension in CORE_EXTENSIONS:
                Ordered.append(f"{Variant}_{Term}{Extension}")
                Ordered.append(f"{Term}_{Variant}{Extension}")
    for Variant in Variants:
        for Date in Dates:
            for Extension in CORE_EXTENSIONS:
                Ordered.append(f"{Variant}_{Date}{Extension}")
                Ordered.append(f"backup_{Variant}_{Date}{Extension}")

    return list(dict.fromkeys(Ordered))


def DatePatterns() -> set[str]:
    Now = datetime.now()
    return {Now.strftime("%Y"), Now.strftime("%Y%m"), Now.strftime("%Y%m%d"),
            Now.strftime("%Y-%m-%d"), str(Now.year - 1)}


def SoftNotFound(base: str, rate: float) -> int | None:
    Response = http.Get(f"{base}/webbuddy-nonexistent-a8f3e91b2c.zip", timeout=10, rate=rate)
    if Response.status == 200:
        return len(Response.text or "")
    return None


def Probe(url: str, baseline: int | None, rate: float) -> int | None:
    Response = http.Get(url, timeout=10, rate=rate)
    if Response.status != 200 or not Response.text:
        return None
    # Archives and dumps are never served as HTML; catch-all pages are
    if baseline is not None and Response.headers.get("Content-Type", "").lower().startswith("text/html"):
        return None
    Size = len(Response.text)
    if baseline is not None and abs(Size - baseline) < 32:
        return None
    return Size
