import os
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Context, Finding, Module, http

# Extension severity: high = credential/data exposure
HIGH = {
    "bak", "sql", "db", "sqlite", "env", "key", "pem", "rsa", "crt", "dump",
    "conf", "config", "cfg", "ini", "log", "swp", "old", "backup", "kdbx",
}
MEDIUM = {
    "zip", "tar", "gz", "tgz", "rar", "7z", "bz2", "xz", "war", "jar", "dll",
    "exe", "msi", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "csv",
    "json", "xml", "yaml", "yml", "sh", "bash", "ps1", "vbs", "ova",
}
EXTENSIONS = HIGH | MEDIUM
SOURCE_KINDS = ("url", "endpoint", "api_endpoint")
MAX_BYTES = 10 * 1024 * 1024


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Finds and downloads exposed sensitive files (backups, configs, keys, DB dumps)")
def FileDownload(target: str, context: Context) -> list:
    DownloadsDirectory = os.path.join(context.bin, "downloads")
    Candidates = []
    for Url in TargetUrls(context, target):
        Extension = UrlExtension(Url)
        if Extension in EXTENSIONS:
            Candidates.append((Url, Extension))
    if not Candidates:
        return []

    Findings = []
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 20))) as Pool:
        Futures = {Pool.submit(Download, Url, context.rate): (Url, Extension) for Url, Extension in Candidates}
        for Future in as_completed(Futures):
            Url, Extension = Futures[Future]
            try:
                Content = Future.result()
            except Exception:
                continue
            if not Content:
                continue
            os.makedirs(DownloadsDirectory, exist_ok=True)
            Name = re.sub(r"[^\w.-]", "_", Url.split("://", 1)[-1])[-160:]
            with open(os.path.join(DownloadsDirectory, Name), "wb") as File:
                File.write(Content[:MAX_BYTES])
            Findings.append(Finding(
                f"Exposed {Extension} file", Url,
                severity="high" if Extension in HIGH else "medium",
                module="file-download",
                evidence=f"HTTP 200, {len(Content)} bytes downloaded"))
    return Findings


def Download(url: str, rate: float) -> bytes | None:
    Status, Content = http.GetBytes(url, timeout=12, rate=rate)
    if Status != 200 or not Content:
        return None
    # None of these are HTML; an HTML body is a catch-all page
    Head = Content[:512].lstrip().lower()
    if Head.startswith((b"<!doctype html", b"<html")):
        return None
    return Content


def UrlExtension(url: str) -> str:
    try:
        Path = urllib.parse.urlparse(url).path.lower()
    except ValueError:
        return ""
    if Path.endswith(".tar.gz"):
        return "tgz"
    Name = Path.rsplit("/", 1)[-1]
    return Name.rsplit(".", 1)[-1] if "." in Name else ""


def TargetUrls(context: Context, host: str) -> list[str]:
    Urls = []
    for Kind in SOURCE_KINDS:
        Urls += context.Assets(kind=Kind, source=host)
    return list(dict.fromkeys(Urls))
