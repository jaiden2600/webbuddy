import json
import os

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module


@Module(batch=True, dependencies=["subdomains-passive"],
        tools=["naabu", "fingerprintx"],
        description="Scans for open ports (naabu) and fingerprints services (fingerprintx)")
def PortScan(targets: list[str], context: Context) -> list[Asset]:
    InputFile = context.WriteList(targets, "ports_input.txt")
    NaabuFile = os.path.join(context.bin, "naabu.jsonl")
    Command = ["naabu", "-list", InputFile, "-top-ports", "100", "-exclude-cdn",
               "-rate", "1000", "-c", "25", "-json", "-o", NaabuFile, "-silent"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    with open(os.path.join(context.bin, "RAW_naabu.txt"), "w") as File:
        RunTool(Command, File, name="naabu", timeout=3600)

    Ports = ParsePorts(NaabuFile)
    if not Ports:
        return []

    # fingerprintx prints JSON to stdout; -w is the per-target timeout in ms
    PortsFile = context.WriteList([Port.value for Port in Ports], "ports.txt")
    ServicesFile = os.path.join(context.bin, "services.jsonl")
    with open(ServicesFile, "w") as File:
        RunTool(["fingerprintx", "-l", PortsFile, "--json", "-w", "2000"],
                File, name="fingerprintx", timeout=1800)

    return Ports + ParseServices(ServicesFile)


def ReadRecords(path: str) -> list[dict]:
    if not os.path.isfile(path):
        return []
    Records = []
    with open(path, errors="ignore") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Records.append(json.loads(Line))
            except json.JSONDecodeError:
                continue
    return Records


def ParsePorts(path: str) -> list[Asset]:
    Assets, Seen = [], set()
    for Record in ReadRecords(path):
        Host = Record.get("host") or Record.get("ip") or ""
        Port = Record.get("port") or ""
        Value = f"{Host}:{Port}"
        if Host and Port and Value not in Seen:
            Seen.add(Value)
            Assets.append(Asset(Value, "port", source=Host, module="port-scan"))
    return Assets


def ParseServices(path: str) -> list[Asset]:
    Assets = []
    for Record in ReadRecords(path):
        # Host first so services line up with port assets
        Host = Record.get("host") or Record.get("ip") or ""
        Port = Record.get("port") or ""
        # Older fingerprintx used "service"
        Protocol = (Record.get("protocol") or Record.get("service") or "unknown").lower()
        Metadata = Record.get("metadata") or {}
        Version = Record.get("version") or Metadata.get("version") or Metadata.get("banner") or ""
        # Banners may hold tabs/newlines that break the line format
        Version = " ".join(str(Version).split())
        if Host and Port:
            Assets.append(Asset(f"{Host}:{Port}\t{Protocol}\t{Version}", "service",
                                source=Host, module="port-scan"))
    return Assets
