import ipaddress
import json
import socket

from webbuddy.sdk import Asset, Context, Finding, Module, Option, http

RIPESTAT = "https://stat.ripe.net/data"

# Holders whose ASNs are shared CDN/cloud infrastructure -- their prefixes are NOT the target's,
# so we never expand the full prefix list for them (Google alone announces ~1400 prefixes).
SHARED_INFRA = (
    "cloudflare", "google", "amazon", "aws", "akamai", "fastly", "microsoft", "azure",
    "cloudfront", "incapsula", "imperva", "sucuri", "digitalocean", "linode", "hetzner",
    "ovh", "godaddy", "automattic", "wpengine", "netlify", "vercel", "heroku", "oracle",
    "alibaba", "tencent", "stackpath", "edgecast", "limelight", "cdn77", "bunny", "gcore",
)

# Never emit more netblocks than this from one organisation ASN
MAX_PREFIXES = 256


@Module(dependencies=["dns-resolve"], category="osint",
        description="Maps each host's IP to its ASN/owner via RIPEstat and enumerates the organisation's netblocks",
        options=[Option("expand", "Set to 'off' to report only the containing prefix, not the whole ASN")])
def AsnEnum(target: str, context: Context) -> list:
    Ips = [Ip for Ip in dict.fromkeys(context.Assets(kind="ip", source=target)) if IsPublic(Ip)]
    if not Ips:
        Resolved = ResolveHost(target)
        Ips = [Resolved] if Resolved and IsPublic(Resolved) else []
    if not Ips:
        return []

    Expand = (context.Option("expand") or "on").lower() != "off"
    Results = []
    SeenAsn = set()
    for Ip in Ips:
        Info = NetworkInfo(Ip, context.rate)
        if not Info:
            continue
        Prefix, Asns = Info
        if Prefix:
            Results.append(Asset(Prefix, "netblock", source=target, module="asn-enum"))
        for AsNumber in Asns:
            if AsNumber in SeenAsn:
                continue
            SeenAsn.add(AsNumber)
            Results += DescribeAsn(target, AsNumber, Ip, Expand, context.rate)
    return Results


def DescribeAsn(target: str, asNumber: str, ip: str, expand: bool, rate: float) -> list:
    Holder = AsOverview(asNumber, rate)
    Shared = IsSharedInfra(Holder)
    Results = [Finding(f"AS{asNumber} ({Holder or 'unknown holder'})", target, severity="info",
                       module="asn-enum", key=f"AS{asNumber}",
                       evidence=f"{ip} is announced by AS{asNumber} ({Holder or 'unknown'})."
                                f"{' Shared CDN/cloud infrastructure -- netblocks not expanded.' if Shared else ''}")]
    if expand and not Shared:
        Prefixes = AnnouncedPrefixes(asNumber, rate)
        if len(Prefixes) > MAX_PREFIXES:
            Results[0] = Finding(f"AS{asNumber} ({Holder or 'unknown holder'})", target, severity="info",
                                 module="asn-enum", key=f"AS{asNumber}",
                                 evidence=f"{ip} is announced by AS{asNumber} ({Holder or 'unknown'}) with "
                                          f"{len(Prefixes)} prefixes -- too many to treat as one org, not expanded.")
        else:
            for Prefix in Prefixes:
                Results.append(Asset(Prefix, "netblock", source=target, module="asn-enum",
                                     metadata={"asn": f"AS{asNumber}", "holder": Holder}))
    return Results


def NetworkInfo(ip: str, rate: float):
    Data = GetJson(f"{RIPESTAT}/network-info/data.json?resource={ip}", rate)
    if Data is None:
        return None
    Payload = Data.get("data") or {}
    Asns = [str(Number) for Number in (Payload.get("asns") or []) if str(Number).strip()]
    return Payload.get("prefix") or "", Asns


def AsOverview(asNumber: str, rate: float) -> str:
    Data = GetJson(f"{RIPESTAT}/as-overview/data.json?resource=AS{asNumber}", rate)
    return ((Data or {}).get("data") or {}).get("holder") or ""


def AnnouncedPrefixes(asNumber: str, rate: float) -> list[str]:
    Data = GetJson(f"{RIPESTAT}/announced-prefixes/data.json?resource=AS{asNumber}", rate)
    Entries = ((Data or {}).get("data") or {}).get("prefixes") or []
    Prefixes = []
    for Entry in Entries:
        Prefix = (Entry or {}).get("prefix")
        if Prefix:
            Prefixes.append(Prefix)
    return Prefixes


# RIPEstat is a third party, so these requests bypass the engagement scope filter
def GetJson(url: str, rate: float):
    Response = http.Get(url, headers={"Accept": "application/json"}, timeout=20, rate=rate, isExternal=True)
    if not Response.status or Response.status >= 400:
        return None
    try:
        return json.loads(Response.text)
    except (ValueError, TypeError):
        return None


def IsSharedInfra(holder: str) -> bool:
    Lowered = (holder or "").lower()
    return any(Keyword in Lowered for Keyword in SHARED_INFRA)


def IsPublic(ip: str) -> bool:
    try:
        Address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (Address.is_private or Address.is_loopback or Address.is_link_local or Address.is_reserved)


def ResolveHost(target: str) -> str:
    Host = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
    try:
        return socket.gethostbyname(Host)
    except (OSError, UnicodeError):
        return ""
