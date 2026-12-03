import json

from webbuddy.sdk import Asset, Context, Module, http

CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"


@Module(batch=True, description="Discovers subdomains by querying crt.sh's Certificate Transparency log API")
def CtLogs(targets: list[str], context: Context) -> list[Asset]:
    Domains = sorted({Domain for Domain in (RootDomain(Target) for Target in targets) if Domain})
    if not Domains:
        return []

    Seen = set()
    Assets = []
    for Domain in Domains:
        Response = http.Get(CRTSH.format(domain=Domain), timeout=20, rate=context.rate, isExternal=True)
        if not Response.status or not Response.text:
            continue
        try:
            Records = json.loads(Response.text)
        except ValueError:
            continue
        if not isinstance(Records, list):
            continue
        for Record in Records:
            for Name in str(Record.get("name_value") or "").split("\n"):
                Host = Clean(Name, Domain)
                if Host and Host not in Seen:
                    Seen.add(Host)
                    Assets.append(Asset(Host, "subdomain", module="crtsh-logs"))
    return Assets


def RootDomain(target: str) -> str | None:
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    Parts = [Part for Part in Host.split(".") if Part]
    # IPs have no root domain
    if len(Parts) < 2 or Parts[-1].isdigit():
        return None
    return ".".join(Parts[-2:])


def Clean(name: str, domain: str) -> str | None:
    Host = name.strip().lower().rstrip(".")
    if Host.startswith("*."):
        Host = Host[2:]
    if not Host or " " in Host or "@" in Host:
        return None
    if Host != domain and not Host.endswith("." + domain):
        return None
    return Host
