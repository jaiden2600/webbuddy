import json
import os
import re

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Context, Finding, Module

DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*(\w+)", re.IGNORECASE)


@Module(batch=True, tools=["dnsx"],
        description="Checks SPF and DMARC TXT records for each target domain via dnsx")
def SpfDmarc(targets: list[str], context: Context) -> list[Finding]:
    Domains = sorted({Domain for Domain in (RootDomain(Target) for Target in targets) if Domain})
    if not Domains:
        return []

    Queries = []
    for Domain in Domains:
        Queries += [Domain, f"_dmarc.{Domain}"]

    InputFile = context.WriteList(Queries, "spf_dmarc_input.txt")
    OutputFile = os.path.join(context.bin, "spf_dmarc.jsonl")
    # -rcode makes dnsx emit answered hosts even without TXT records
    Command = ["dnsx", "-l", InputFile, "-txt", "-json", "-o", OutputFile, "-rcode", "noerror,nxdomain",
               "-rl", "150", "-silent"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    with open(os.path.join(context.bin, "RAW_spf_dmarc.txt"), "w") as File:
        Process = RunTool(Command, File, name="dnsx", timeout=300)

    # Failed lookup would flag every domain as missing SPF/DMARC
    if Process is None or Process.returncode != 0:
        context.Log("spf-dmarc: dnsx failed, skipping SPF/DMARC checks")
        return []
    return Analyze(OutputFile, Domains)


def RootDomain(target: str) -> str | None:
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    Parts = [Part for Part in Host.split(".") if Part]
    # IPs have no root domain
    if len(Parts) < 2 or Parts[-1].isdigit():
        return None
    return ".".join(Parts[-2:])


def Analyze(path: str, domains: list[str]) -> list[Finding]:
    # Only names dnsx got an answer for; the rest are unknown, not missing
    SpfByDomain, DmarcByDomain = {}, {}
    if os.path.isfile(path):
        with open(path, errors="ignore") as File:
            for Line in File:
                Line = Line.strip()
                if not Line:
                    continue
                try:
                    Record = json.loads(Line)
                except json.JSONDecodeError:
                    continue
                Host = (Record.get("host") or "").rstrip(".").lower()
                Status = str(Record.get("status_code") or "NOERROR").upper()
                Txt = Record.get("txt") or []
                if Host.startswith("_dmarc."):
                    DmarcByDomain[Host[len("_dmarc."):]] = Txt
                elif Status == "NOERROR":
                    SpfByDomain[Host] = Txt

    Findings = []
    for Domain in domains:
        # NXDOMAIN or unanswered apex
        if Domain not in SpfByDomain:
            continue
        Findings += CheckSpf(Domain, SpfByDomain[Domain])
        if Domain in DmarcByDomain:
            Findings += CheckDmarc(Domain, DmarcByDomain[Domain])
    return Findings


def CheckSpf(domain: str, records: list[str]) -> list[Finding]:
    SpfRecords = [Record for Record in records if Record.strip().lower().startswith("v=spf1")]
    if not SpfRecords:
        return [Finding("No SPF record", domain, severity="low", module="spf-dmarc",
                        evidence="No TXT record starting with v=spf1 -- domain is not protected "
                                 "against sender spoofing via SPF")]
    Spf = SpfRecords[0]
    Terms = Spf.lower().split()
    # Bare "all" defaults to the + qualifier
    if "+all" in Terms or "all" in Terms:
        return [Finding("SPF record allows all senders (+all)", domain, severity="medium",
                        module="spf-dmarc", evidence=Spf)]
    if "?all" in Terms:
        return [Finding("SPF record is neutral (?all) -- provides no spoofing protection", domain,
                        severity="low", module="spf-dmarc", evidence=Spf)]
    if "~all" in Terms:
        return [Finding("SPF record uses softfail (~all) -- spoofed mail is accepted, only flagged",
                        domain, severity="low", module="spf-dmarc", evidence=Spf)]
    # redirect= delegates the policy
    if "-all" not in Terms and not any(Term.startswith("redirect=") for Term in Terms):
        return [Finding("SPF record has no enforcement mechanism (missing all qualifier)", domain,
                        severity="low", module="spf-dmarc", evidence=Spf)]
    return []


def CheckDmarc(domain: str, records: list[str]) -> list[Finding]:
    DmarcRecords = [Record for Record in records if Record.strip().lower().startswith("v=dmarc1")]
    if not DmarcRecords:
        return [Finding("No DMARC record", domain, severity="medium", module="spf-dmarc",
                        evidence="No _dmarc TXT record -- spoofed mail claiming to be from this "
                                 "domain won't be rejected or quarantined")]
    Dmarc = DmarcRecords[0]
    Findings = []
    PolicyMatch = DMARC_POLICY_RE.search(Dmarc)
    Policy = PolicyMatch.group(1).lower() if PolicyMatch else ""
    if Policy == "none":
        Findings.append(Finding("DMARC policy set to 'none' (monitor-only)", domain, severity="low",
                                module="spf-dmarc", evidence=Dmarc))
    elif not Policy:
        Findings.append(Finding("DMARC record missing policy (p=) tag", domain, severity="medium",
                                module="spf-dmarc", evidence=Dmarc))
    if "rua=" not in Dmarc.lower():
        Findings.append(Finding("DMARC record has no aggregate-report address (rua=)", domain,
                                severity="info", module="spf-dmarc",
                                evidence="Without rua= there is no visibility into spoofing attempts"))
    return Findings
