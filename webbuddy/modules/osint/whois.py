import re
import socket

from webbuddy.sdk import Context, Finding, Module

IANA = "whois.iana.org"
FALLBACK_SERVER = "whois.verisign-grs.com"
TIMEOUT = 10


@Module(batch=True, description="Performs WHOIS lookups via IANA referral to retrieve domain registration info")
def Whois(targets: list[str], context: Context) -> list[Finding]:
    Findings = []
    for Domain in dict.fromkeys(RootDomain(Target) for Target in targets):
        if not Domain:
            continue
        WhoisFinding = ParseRecord(Domain, Lookup(Domain))
        if WhoisFinding:
            Findings.append(WhoisFinding)
    return Findings


def RootDomain(target: str) -> str | None:
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    Parts = [Part for Part in Host.split(".") if Part]
    # IPs have no root domain
    if len(Parts) < 2 or Parts[-1].isdigit():
        return None
    return ".".join(Parts[-2:])


def Query(server: str, query: str) -> str:
    try:
        with socket.create_connection((server, 43), timeout=TIMEOUT) as Connection:
            Connection.sendall((query + "\r\n").encode())
            Chunks = []
            while True:
                Data = Connection.recv(4096)
                if not Data:
                    break
                Chunks.append(Data)
        return b"".join(Chunks).decode(errors="ignore")
    except (OSError, UnicodeError):
        return ""


def Lookup(domain: str) -> str:
    Match = re.search(r"(?im)^refer:\s*(\S+)", Query(IANA, domain))
    return Query(Match.group(1) if Match else FALLBACK_SERVER, domain)


def ParseRecord(domain: str, record: str) -> Finding | None:
    if not record.strip():
        return None
    Registrar = Field(record, ["Registrar"])
    Created = Field(record, ["Creation Date", "created", "Registered on"])
    Expiry = Field(record, ["Registry Expiry Date", "Expiry Date", "paid-till"])
    NameServers = sorted({Server.lower() for Server in re.findall(r"(?im)^\s*Name Server:\s*(\S+)", record)})

    Parts = []
    if Registrar:
        Parts.append(f"registrar={Registrar}")
    if Created:
        Parts.append(f"created={Created}")
    if Expiry:
        Parts.append(f"expires={Expiry}")
    if NameServers:
        Parts.append(f"nameservers={','.join(NameServers[:4])}")
    if not Parts:
        return None
    return Finding("WHOIS record", domain, severity="info", module="whois", evidence="; ".join(Parts))


def Field(record: str, names: list[str]) -> str | None:
    for Name in names:
        Match = re.search(rf"(?im)^\s*{re.escape(Name)}:[ \t]*(\S.*)$", record)
        if Match:
            return Match.group(1).strip()
    return None
