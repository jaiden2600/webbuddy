import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Finding, Module, http

MAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Discovers exposed JavaScript source maps (.map files) referenced by or adjacent to JS assets")
def SecretsSourceMap(target, context):
    JsUrls = [Link for Link in context.Assets(kind="url", source=target) if Link.split("?")[0].endswith(".js")][:40]
    if not JsUrls:
        return []

    Candidates = set()
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 20)) as Pool:
        Futures = {Pool.submit(http.Get, Link, None, None, 10, context.rate): Link for Link in JsUrls}
        for Future in as_completed(Futures):
            JsUrl = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if not Response.status or not Response.text:
                continue
            Match = MAP_COMMENT_RE.search(Response.text[-2000:])
            if Match:
                Candidates.add(urllib.parse.urljoin(JsUrl, Match.group(1)))
            Candidates.add(JsUrl + ".map")

    Findings = []
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 20)) as Pool:
        Futures = {Pool.submit(http.Get, Link, None, None, 10, context.rate): Link for Link in Candidates}
        for Future in as_completed(Futures):
            MapUrl = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if not Response.status or not Response.text:
                continue
            SourceCount = AsSourceMap(Response.text)
            if SourceCount is None:
                continue
            Findings.append(Finding("Exposed JavaScript source map", MapUrl, severity="low",
                                    module="secrets-source-map",
                                    evidence=f"Valid source map referencing {SourceCount} source file(s)"))
            Findings.append(Asset(MapUrl, "source_map", source=target, module="secrets-source-map"))
    return Findings


def AsSourceMap(text):
    if len(text) > 20_000_000:
        return None
    try:
        Data = json.loads(text)
    except Exception:
        return None
    if not isinstance(Data, dict) or "sources" not in Data or "mappings" not in Data:
        return None
    return len(Data.get("sources") or [])
