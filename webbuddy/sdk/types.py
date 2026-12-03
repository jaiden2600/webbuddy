import os
import shutil
import threading

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {Severity: Rank for Rank, Severity in enumerate(SEVERITIES)}


# Identity is (module, target, title, key); evidence is the latest observation,
# so random markers or timings in it never create duplicates
class Finding:
    def __init__(self, title: str, target: str, severity: str = "info", evidence: str = "",
                 module: str = "", metadata: dict | None = None, key: str = ""):
        self.title = title
        self.target = target
        self.severity = severity if severity in SEVERITIES else "info"
        self.evidence = evidence
        self.module = module
        self.metadata = metadata or {}
        # Distinguishes same-title findings on one target
        self.key = key or ""

    def ToDict(self) -> dict:
        return {
            "title":    self.title,
            "target":   self.target,
            "severity": self.severity,
            "evidence": self.evidence,
            "module":   self.module,
            "metadata": self.metadata,
            "key":      self.key,
        }


# Something discovered; scannable kinds feed the next phase
class Asset:
    def __init__(self, value: str, kind: str, source: str | None = None, module: str = "",
                 metadata: dict | None = None):
        self.value = value
        self.kind = kind
        self.source = source
        self.module = module
        self.metadata = metadata or {}

    def ToDict(self) -> dict:
        return {
            "value":    self.value,
            "kind":     self.kind,
            "source":   self.source,
            "module":   self.module,
            "metadata": self.metadata,
        }


# A full request loaded via --request FILE
class RawRequest:
    def __init__(self, method: str, url: str, headers: dict | None, body: str | None):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.body = body or ""

    def ContentType(self) -> str:
        for Key, Value in self.headers.items():
            if Key.lower() == "content-type":
                return Value
        return ""

    # Mutated copy; the original is shared across threads
    def With(self, body: str | None = None, headers: dict | None = None,
             url: str | None = None) -> "RawRequest":
        NewHeaders = dict(self.headers)
        if headers:
            NewHeaders.update(headers)
        return RawRequest(self.method, url or self.url, NewHeaders,
                          self.body if body is None else body)


# Module-declared CLI flag, read back via context.Option()
class Option:
    def __init__(self, name: str, help: str = "", default=None):
        self.name = name
        self.help = help
        self.default = default


class Context:
    def __init__(self, workspace: str = "", bin: str = "", rate: float = 0.0, concurrency: int = 100,
                 scope=None, options: dict | None = None, request: RawRequest | None = None,
                 resolvers: str = ""):
        self.workspace = workspace
        self.bin = bin
        self.rate = rate
        self.concurrency = concurrency
        self.scope = scope
        self.options = options or {}
        # Comma-separated --resolver list
        self.resolvers = resolvers or ""
        self.request = request
        # http.Snapshot() for modules with their own client
        self.http: dict = {}
        # (value, kind, source) tuples, refreshed per module
        self.assets: list = []
        self.httpcache: dict = {}
        self.httplock = threading.Lock()

    # Shared GET; don't mutate the response
    def CachedGet(self, url: str, timeout: int = 15, rate: float = 0.0):
        with self.httplock:
            if url in self.httpcache:
                return self.httpcache[url]
        import webbuddy.sdk.http as http
        Response = http.Get(url, timeout=timeout, rate=rate)
        with self.httplock:
            return self.httpcache.setdefault(url, Response)

    def Option(self, name: str, default=None):
        return self.options.get(name, default)

    def Assets(self, kind: str | None = None, source: str | None = None) -> list[str]:
        Values = []
        for Value, Kind, Source in self.assets:
            if kind and Kind != kind:
                continue
            if source and Source != source:
                continue
            Values.append(Value)
        return Values

    # Writes values to the scratch dir for '-l file' style tools
    def WriteList(self, values, name: str = "input.txt") -> str:
        os.makedirs(self.bin, exist_ok=True)
        Path = os.path.join(self.bin, name)
        with open(Path, "w") as File:
            for Value in values:
                File.write(str(Value) + "\n")
        return Path

    def Log(self, message: str) -> None:
        print(f"    {message}")


# What both .py and .yaml modules compile into
class ModuleSpec:
    def __init__(self, name: str | None, category: str | None, description: str, run,
                 severity: str = "info", tools: list | None = None, dependencies: list | None = None,
                 phase: str | None = None, kind: str = "python", batch: bool = False,
                 options: list | None = None):
        self.name = name
        self.category = category
        self.description = description
        self.severity = severity
        self.tools = tools or []
        self.dependencies = dependencies or []
        self.phase = phase
        self.kind = kind
        # Run once with the whole target list
        self.batch = batch
        self.options = options or []
        self.run = run

    def Run(self, target, context: Context) -> list:
        return Normalize(self.run(target, context))

    def CheckTools(self) -> list[str]:
        return [Tool for Tool in self.tools if not shutil.which(Tool)]


# Modules may return None, one item, or a list
def Normalize(result) -> list:
    if result is None:
        return []
    if isinstance(result, (Finding, Asset)):
        return [result]
    return list(result)
