import json
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http, wordlist

FINGERPRINTS_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
FINGERPRINTS_NAME = "can-i-take-over-xyz.json"


@Module(batch=True, dependencies=["subdomains-passive"],
        description="Checks discovered hosts against known dangling-service takeover fingerprints")
def SubdomainTakeover(targets, context):
    Fingerprints = LoadFingerprints()
    if not Fingerprints:
        context.Log("subdomain-takeover: fingerprint database unavailable (no network and no cached copy)")
        return []

    Hosts = context.Assets(kind="subdomain") or context.Assets(kind="resolved") or list(targets)
    if not Hosts:
        return []

    Findings = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 30)) as Pool:
        Futures = {Pool.submit(Check, Hostname, Fingerprints, context.rate): Hostname for Hostname in Hosts}
        for Future in as_completed(Futures):
            Host = Futures[Future]
            try:
                Hit = Future.result()
            except Exception:
                continue
            if Hit:
                Service, Discussion = Hit
                Findings.append(Finding(
                    f"Subdomain takeover candidate: {Service}",
                    Host if Host.startswith("http") else f"https://{Host}",
                    severity="high", module="subdomain-takeover",
                    evidence=f"Response body matches {Service} fingerprint. {Discussion}"))
    return Findings


def Check(host, fingerprints, rate):
    Url = host if host.startswith("http") else f"https://{host}"
    Response = http.Get(Url, timeout=8, rate=rate)
    if not Response.status or not Response.text:
        return None
    Body = Response.text
    for Fingerprint in fingerprints:
        # NXDOMAIN entries need real DNS resolution to confirm, not body content
        if Fingerprint.get("nxdomain") or not Fingerprint.get("vulnerable"):
            continue
        Marker = Fingerprint.get("fingerprint", "")
        if Marker and Marker in Body:
            return (Fingerprint.get("service", "unknown"), Fingerprint.get("discussion", ""))
    return None


def LoadFingerprints():
    Path = wordlist.Fetch(FINGERPRINTS_URL, FINGERPRINTS_NAME)
    if not Path:
        return []
    try:
        with open(Path, encoding="utf-8", errors="ignore") as File:
            return json.load(File)
    except Exception:
        return []
