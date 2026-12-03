import contextlib
import io
import json
import os

from webbuddy.intelligence.source import AsSource, ScanSource

ASSET_FILES = {
    "subdomains":    "subdomains.txt",
    "endpoints":     "endpoints.txt",
    "parameters":    "parameters.txt",
    "technology":    "technology.txt",
    "api_endpoints": "api_endpoints.txt",
}

LABELS = {
    "subdomains":    "Subdomains",
    "endpoints":     "Endpoints",
    "parameters":    "Parameters",
    "technology":    "Technology",
    "api_endpoints": "API Endpoints",
    "nuclei":        "Findings",
}


class ScanDiff:
    def __init__(self, old: ScanSource | str, new: ScanSource | str):
        self.old = AsSource(old)
        self.new = AsSource(new)

    def DiffLines(self, old: list[str], new: list[str]) -> dict:
        OldSet, NewSet = set(old), set(new)
        return {
            "added":           sorted(NewSet - OldSet),
            "removed":         sorted(OldSet - NewSet),
            "unchanged_count": len(OldSet & NewSet),
        }

    def FindingLines(self, source: ScanSource) -> list[str]:
        return [f"[{Finding.get('severity', 'info')}] {Finding.get('title', '')} {Finding.get('target', '')}"
                for Finding in source.database.AllFindings()]

    def Run(self) -> dict:
        # "nuclei" holds every finding, kept for watch/notify consumers
        Result = {Key: self.DiffLines(self.old.Lines(Name), self.new.Lines(Name))
                  for Key, Name in ASSET_FILES.items()}
        Result["nuclei"] = self.DiffLines(self.FindingLines(self.old), self.FindingLines(self.new))
        return Result

    def PrintSummary(self, diff: dict) -> None:
        print("=== Web Buddy Diff ===")
        print(f"Old: {self.old.workspace} ({self.WorkspaceDate(self.old)})")
        print(f"New: {self.new.workspace} ({self.WorkspaceDate(self.new)})")

        HasOutput = False
        for Key, Label in LABELS.items():
            Section = diff.get(Key, {})
            Added = Section.get("added", [])
            Removed = Section.get("removed", [])
            UnchangedCount = Section.get("unchanged_count", 0)
            if not Added and not Removed and not UnchangedCount:
                continue

            HasOutput = True
            print(f"\n{Label}:")
            if Added:
                Suffix = f", ... (+{len(Added) - 3} more)" if len(Added) > 3 else ""
                print(f"  + {len(Added)} new:  {', '.join(Added[:3])}{Suffix}")
            if Removed:
                Suffix = f", ... (+{len(Removed) - 3} more)" if len(Removed) > 3 else ""
                print(f"  - {len(Removed)} removed: {', '.join(Removed[:3])}{Suffix}")
            if UnchangedCount:
                print(f"  = {UnchangedCount} unchanged")

        if not HasOutput:
            print("\n(no comparable output files found)")

    def SaveReport(self, diff: dict, path: str) -> None:
        self.WriteAtomic(path + ".json", json.dumps(diff, indent=2))
        Buffer = io.StringIO()
        with contextlib.redirect_stdout(Buffer):
            self.PrintSummary(diff)
        self.WriteAtomic(path + ".txt", Buffer.getvalue())

    def WriteAtomic(self, path: str, content: str) -> None:
        Temporary = path + ".tmp"
        with open(Temporary, "w", encoding="utf-8") as File:
            File.write(content)
        os.replace(Temporary, path)

    def WorkspaceDate(self, source: ScanSource) -> str:
        return (source.State().get("created_at") or "")[:10] or "unknown"
