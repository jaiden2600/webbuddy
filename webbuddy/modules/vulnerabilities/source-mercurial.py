from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, http

REQUIRES_MARKERS = ("revlogv1", "store", "fncache", "dotencode", "generaldelta")
OTHER_PATHS = ["/.hg/dirstate", "/.hg/store/00manifest.i", "/.hg/branch"]


@Module(dependencies=["http-probe"],
        description="Detects an exposed .hg (Mercurial) working-copy directory")
def SourceMercurial(target, context):
    Base = target if target.startswith("http") else f"https://{target}"
    Base = Base.rstrip("/")

    Response = http.Get(Base + "/.hg/requires", timeout=10, rate=context.rate)
    if Response.status != 200 or not any(Marker in Response.text for Marker in REQUIRES_MARKERS):
        return []

    Hits = ["/.hg/requires"]
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 10)) as Pool:
        Futures = {Pool.submit(http.Get, Base + Suffix, None, None, 10, context.rate): Suffix for Suffix in OTHER_PATHS}
        for Future in as_completed(Futures):
            Path = Futures[Future]
            try:
                Result = Future.result()
            except Exception:
                continue
            if Result.status == 200 and Result.text:
                Hits.append(Path)

    return [Finding("Exposed .hg working-copy directory", Base + "/.hg/", severity="critical",
                    module="source-mercurial",
                    evidence=f"Confirmed via {', '.join(sorted(Hits))} - repository source is downloadable")]
