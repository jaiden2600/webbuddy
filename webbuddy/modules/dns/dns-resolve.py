import json
import os

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module


@Module(batch=True, dependencies=["subdomains-passive"], tools=["dnsx"],
        description="Resolves hosts to A/AAAA records via dnsx (live hosts + IPs)")
def DnsResolve(targets: list[str], context: Context) -> list[Asset]:
    HostsFile = context.WriteList(targets, "dns_input.txt")
    OutputFile = os.path.join(context.bin, "dns_records.jsonl")
    Command = ["dnsx", "-l", HostsFile, "-a", "-aaaa", "-cname", "-json", "-o", OutputFile,
               "-rl", "150", "-t", "100", "-retry", "1", "-silent"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    with open(os.path.join(context.bin, "RAW_dnsx.txt"), "w") as File:
        RunTool(Command, File, name="dnsx", timeout=900)

    return Parse(OutputFile)


def Parse(path: str) -> list[Asset]:
    if not os.path.isfile(path):
        return []
    Assets = []
    Seen = set()
    with open(path, errors="ignore") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
            except json.JSONDecodeError:
                continue
            Host = (Record.get("host") or "").strip().rstrip(".")
            if not Host:
                continue
            Ips = [Ip.strip() for Key in ("a", "aaaa") for Ip in (Record.get(Key) or [])]
            # CNAME-only (dangling) or NXDOMAIN hosts are not live
            Entries = [("resolved", Host, None)] if Ips else []
            Entries += [("ip", Ip, Host) for Ip in Ips]
            Entries += [("cname", Cname.strip().rstrip("."), Host) for Cname in (Record.get("cname") or [])]
            for Kind, Value, Source in Entries:
                if Value and (Kind, Value, Source) not in Seen:
                    Seen.add((Kind, Value, Source))
                    Assets.append(Asset(Value, Kind, source=Source, module="dns-resolve"))
    return Assets
