import json
import os
import urllib.parse

from webbuddy.core.helpers import RunTool
from webbuddy.sdk import Asset, Context, Module, http


@Module(batch=True, tools=["httpx"],
        description="Probes hosts over HTTP/HTTPS with httpx (live hosts, status, title, tech)")
def HttpProbe(targets: list[str], context: Context) -> list[Asset]:
    InputFile = context.WriteList(targets, "httpx_input.txt")
    JsonFile = os.path.join(context.bin, "httpx.jsonl")
    Command = ["httpx", "-l", InputFile, "-sc", "-title", "-td", "-server", "-ip", "-cl",
               "-cdn", "-fhr", "-t", str(max(1, min(context.concurrency, 50))), "-rl", "150",
               "-timeout", "12", "-retries", "2", "-nc", "-j", "-o", JsonFile]
    if context.rate > 0:
        Command += ["-delay", f"{context.rate}s"]
    if context.resolvers:
        Command += ["-r", context.resolvers]
    Command += http.ToolArguments(context.http or {})
    with open(os.path.join(context.bin, "RAW_httpx.txt"), "w") as File:
        RunTool(Command, File, name="httpx", timeout=1800)

    return Parse(JsonFile)


def Parse(path: str) -> list[Asset]:
    if not os.path.isfile(path):
        return []
    Assets = []
    Seen = set()
    with open(path, errors="replace") as File:
        for Line in File:
            Line = Line.strip()
            if not Line:
                continue
            try:
                Record = json.loads(Line)
            except json.JSONDecodeError:
                continue
            if Record.get("failed"):
                continue
            Host = (urllib.parse.urlparse(Record.get("url") or "").hostname or Record.get("host") or "").lower()
            if not Host:
                continue
            if Host not in Seen:
                Seen.add(Host)
                Assets.append(Asset(Host, "live_host", module="http-probe"))
            Assets.append(Asset(SummaryLine(Record), "technology", source=Host,
                                module="http-probe", metadata=Metadata(Record)))
    return Assets


def Metadata(record: dict) -> dict:
    return {
        "url":         record.get("url", ""),
        "status_code": record.get("status_code"),
        "title":       record.get("title", ""),
        "webserver":   record.get("webserver", ""),
        "tech":        list(record.get("tech") or []),
        "a":           list(record.get("a") or []),
        "cdn":         bool(record.get("cdn")),
        "cdn_name":    record.get("cdn_name", ""),
    }


def SummaryLine(record: dict) -> str:
    # url [status] [title] [server,tech] [ip]
    Parts = [record.get("url", "")]
    if record.get("status_code") is not None:
        Parts.append(f"[{record['status_code']}]")
    if record.get("title"):
        Parts.append(f"[{record['title']}]")
    Technologies = list(record.get("tech") or [])
    if record.get("webserver"):
        Technologies.insert(0, record["webserver"])
    if Technologies:
        Parts.append("[" + ",".join(Technologies) + "]")
    # Newer httpx: host is the name, host_ip the address
    Ip = (record.get("a") or [None])[0] or record.get("host_ip") or record.get("host")
    if Ip:
        Parts.append(f"[{Ip}]")
    return " ".join(Parts)
