import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

from webbuddy.sdk import Context, Finding, Module, http

MAX_CANDIDATES = 600

LOG_NAMES = ["access", "error", "debug", "info", "warn", "warning", "fatal", "security",
             "auth", "application", "system", "webserver", "app", "server", "request",
             "response", "transaction", "event", "service", "audit"]
EXTENSIONS = [".log", ".txt", ".sql"]
ROTATED = [".log.1", ".log.gz", ".log.0"]
LOG_DIRECTORIES = ["", "logs/", "log/"]
TLDS = {"com", "org", "net", "io", "co", "uk", "de", "fr", "edu", "gov", "info", "biz"}


@Module(dependencies=["http-probe"],
        description="Guesses exposed log filenames (common, domain-named, date-stamped) and confirms which are reachable")
def LogFinder(target: str, context: Context) -> list:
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
                Findings.append(Finding(f"Exposed log file: {Name}", f"{Base}/{Name}", severity="medium",
                                        module="log-finder",
                                        evidence=f"HTTP 200, {Size} bytes, distinct from the soft-404 baseline"))
    return Findings


def BuildCandidates(host: str) -> list[str]:
    Variants = DomainVariants(host)
    Dates = DatePatterns()
    Ordered = []

    for Directory in LOG_DIRECTORIES:
        for Name in LOG_NAMES:
            for Extension in EXTENSIONS:
                Ordered.append(f"{Directory}{Name}{Extension}")
    for Directory in LOG_DIRECTORIES:
        for Name in LOG_NAMES:
            for Extension in ROTATED:
                Ordered.append(f"{Directory}{Name}{Extension}")
    # Named after the target's domain
    for Variant in Variants:
        for Extension in EXTENSIONS:
            Ordered.append(f"{Variant}{Extension}")
        for Name in LOG_NAMES:
            Ordered.append(f"{Variant}_{Name}.log")
    for Name in LOG_NAMES:
        for Date in Dates:
            Ordered.append(f"{Name}-{Date}.log")
            Ordered.append(f"{Name}.{Date}.log")
            Ordered.append(f"{Name}_{Date}.log")
    for Date in Dates:
        for Variant in Variants:
            Ordered.append(f"{Variant}_{Date}.log")
        Ordered.append(f"{Date}_log.txt")

    return list(dict.fromkeys(Ordered))


def DomainVariants(host: str) -> list[str]:
    Parts = [Part for Part in host.split(".") if Part and Part not in TLDS]
    Ordered = []
    if Parts:
        Ordered.append(Parts[-1])
        Ordered += Parts
        Ordered.append("_".join(Parts))
    Ordered.append(host.replace(".", "_"))
    return list(dict.fromkeys(Variant for Variant in Ordered if Variant))


def DatePatterns() -> list[str]:
    # Last 7 days in both rotation formats, plus month/year
    Now = datetime.now(timezone.utc)
    Dates = []
    for Offset in range(7):
        Day = Now - timedelta(days=Offset)
        Dates.append(Day.strftime("%Y-%m-%d"))
        Dates.append(Day.strftime("%Y%m%d"))
    Dates += [Now.strftime("%Y%m"), Now.strftime("%Y"), str(Now.year - 1)]
    return list(dict.fromkeys(Dates))


def SoftNotFound(base: str, rate: float) -> int | None:
    Response = http.Get(f"{base}/webbuddy-nonexistent-a8f3e91b2c.log", timeout=10, rate=rate)
    if Response.status == 200:
        return len(Response.text or "")
    return None


def Probe(url: str, baseline: int | None, rate: float) -> int | None:
    Response = http.Get(url, timeout=10, rate=rate)
    if Response.status != 200 or not Response.text:
        return None
    # Logs are never served as HTML; catch-all pages are
    if baseline is not None and Response.headers.get("Content-Type", "").lower().startswith("text/html"):
        return None
    Size = len(Response.text)
    if baseline is not None and abs(Size - baseline) < 32:
        return None
    return Size
