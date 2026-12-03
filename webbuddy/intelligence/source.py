# Maps virtual v1 filenames onto webbuddy.db queries

from webbuddy.core.database import Database

FILE_KINDS = {
    "subdomains.txt":    ["subdomain"],
    "resolved.txt":      ["resolved", "host"],
    "live_hosts.txt":    ["live_host"],
    "endpoints.txt":     ["url", "endpoint"],
    "parameters.txt":    ["parameter"],
    "api_endpoints.txt": ["api_endpoint"],
    "graphql-endpoints.txt": ["graphql_endpoint"],
    "technology.txt":    ["technology"],
    "fingerprints.txt":  ["fingerprint"],
    "buckets.txt":       ["bucket"],
    "ips.txt":           ["ip"],
    "ports.txt":         ["port"],
    "services.txt":      ["service"],
    "cnames.txt":        ["cname"],
}

# Module name -> v1 source module the scoring rules key on
MODULE_TO_V1 = {
    "cve-detection":       "vulnerabilities",
    "software-scan":       "vulnerabilities",
    "parameter-fuzz":      "vulnerabilities",
    "technology-detect":   "technology",
    "tls-check":           "technology",
    "javascript-analysis": "javascript",
    "cloud-enum":          "cloud",
    "dirscan":             "fuzzing",
}


def AsSource(source) -> "ScanSource":
    return source if isinstance(source, ScanSource) else ScanSource(source)


class ScanSource:
    def __init__(self, workspace: str):
        self.workspace = workspace
        self.database = Database(workspace)
        self.products: dict = {}

    def Close(self) -> None:
        try:
            self.database.Close()
        except Exception:
            pass

    def SetProduct(self, name: str, data) -> None:
        self.products[name] = data

    def Lines(self, *parts: str) -> list[str]:
        # Subdirectory paths were v1 tool outputs; none exist in the DB
        if len(parts) != 1:
            return []
        Output: list[str] = []
        for Kind in FILE_KINDS.get(parts[0], []):
            Output += self.database.AssetsByKind(Kind)
        return Output

    def Json(self, *parts: str):
        Name = parts[-1]
        if Name in self.products:
            return self.products[Name]
        if Name == "findings.json":
            return self.database.AllFindings()
        if Name == "state.json":
            return self.State()
        return None

    def Jsonl(self, *parts: str) -> list[dict]:
        # httpx records carried on technology assets
        if parts[-1] == "technology.json":
            return [Metadata for Metadata in self.database.AssetMetadata("technology") if Metadata]
        return []

    def Findings(self) -> list[dict]:
        # DB findings in the FindingsEngine shape
        Output = []
        for Finding in self.database.AllFindings():
            Module = Finding.get("module") or ""
            Output.append({
                "severity":       Finding.get("severity") or "info",
                "title":          Finding.get("title") or "",
                "target":         Finding.get("target") or "",
                "source_modules": [MODULE_TO_V1.get(Module, Module)] if Module else [],
                "details":        Finding.get("evidence") or "",
                "related":        [],
            })
        return Output

    def State(self) -> dict:
        Scan = self.database.Scan()
        Modules: dict[str, dict] = {}
        # One row per (module, target); aggregate per module
        for Run in self.database.ModuleRuns():
            Entry = Modules.setdefault(Run["module"], {
                "status":  "completed",
                "results": {"finding_count": 0, "asset_count": 0},
            })
            if Run["status"] != "completed":
                Entry["status"] = Run["status"]
            Entry["results"]["finding_count"] += Run["finding_count"] or 0
            Entry["results"]["asset_count"] += Run["asset_count"] or 0
        return {
            "target":     Scan.get("target", ""),
            "created_at": Scan.get("created_at", ""),
            "status":     Scan.get("status", ""),
            "modules":    Modules,
        }
