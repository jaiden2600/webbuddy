import json
import os
import sqlite3
from datetime import datetime, timezone

DATABASE_NAME = "webbuddy.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    target     TEXT,
    created_at TEXT,
    updated_at TEXT,
    status     TEXT,
    tags       TEXT,
    notes      TEXT
);
CREATE TABLE IF NOT EXISTS module_run (
    id            INTEGER PRIMARY KEY,
    module        TEXT,
    target        TEXT,
    status        TEXT,
    started_at    TEXT,
    finished_at   TEXT,
    finding_count INTEGER DEFAULT 0,
    asset_count   INTEGER DEFAULT 0,
    error         TEXT,
    UNIQUE(module, target)
);
CREATE TABLE IF NOT EXISTS asset (
    id            INTEGER PRIMARY KEY,
    value         TEXT,
    kind          TEXT,
    source_target TEXT,
    module        TEXT,
    created_at    TEXT,
    metadata_json TEXT,
    UNIQUE(value, kind)
);
CREATE TABLE IF NOT EXISTS finding (
    id            INTEGER PRIMARY KEY,
    module        TEXT,
    target        TEXT,
    title         TEXT,
    severity      TEXT,
    evidence      TEXT,
    created_at    TEXT,
    metadata_json TEXT,
    identity      TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tool_output (
    id         INTEGER PRIMARY KEY,
    name       TEXT UNIQUE,
    content    BLOB,
    size       INTEGER,
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_asset_kind ON asset(kind);
CREATE INDEX IF NOT EXISTS idx_finding_sev ON finding(severity);
"""

FINISHED_STATUSES = ("completed", "failed", "interrupted")


def NowIso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# A workspace is a directory holding webbuddy.db, or a .db path
def ResolveDatabasePath(workspace: str) -> str:
    if workspace.endswith(".db"):
        return workspace
    return os.path.join(workspace, DATABASE_NAME)


# (directory, prefix) for export-/intel- output folders
def OutputBase(workspace: str) -> tuple[str, str]:
    if workspace.endswith(".db"):
        Directory = os.path.dirname(os.path.abspath(workspace)) or "."
        Stem = os.path.splitext(os.path.basename(workspace))[0]
        return Directory, Stem + "-"
    return workspace, ""


def ParseMetadata(raw: str | None) -> dict:
    try:
        Parsed = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    return Parsed if isinstance(Parsed, dict) else {}


class Database:
    def __init__(self, workspace: str):
        self.workspace = workspace
        self.path = ResolveDatabasePath(workspace)
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(SCHEMA)
        self.Migrate()
        self.connection.commit()

    def Migrate(self) -> None:
        Columns = {Row["name"] for Row in self.connection.execute("PRAGMA table_info(finding)")}
        if "identity" not in Columns:
            # Older workspaces keyed findings on evidence; a lone finding per
            # title moves to the new identity, same-title groups keep evidence
            self.connection.execute("ALTER TABLE finding ADD COLUMN identity TEXT DEFAULT ''")
            self.connection.execute(
                "DELETE FROM finding WHERE id NOT IN "
                "(SELECT MIN(id) FROM finding GROUP BY module, target, title, evidence)")
            self.connection.execute(
                "UPDATE finding SET identity = CASE WHEN "
                "(SELECT COUNT(*) FROM finding AS Other WHERE Other.module = finding.module "
                "AND Other.target = finding.target AND Other.title = finding.title) = 1 "
                "THEN '' ELSE COALESCE(evidence, '') END")
        self.connection.execute("DROP INDEX IF EXISTS idx_finding_unique")
        self.connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_identity "
            "ON finding(module, target, title, identity)")

    def Init(self, target: str, tags: list | None = None, notes: str | None = None) -> None:
        Now = NowIso()
        Row = self.connection.execute("SELECT id FROM scan WHERE id = 1").fetchone()
        if Row:
            self.connection.execute("UPDATE scan SET updated_at = ?, status = 'running' WHERE id = 1", (Now,))
        else:
            self.connection.execute(
                "INSERT INTO scan (id, target, created_at, updated_at, status, tags, notes) "
                "VALUES (1, ?, ?, ?, 'running', ?, ?)",
                (target, Now, Now, json.dumps(tags or []), notes or ""),
            )
        self.connection.commit()

    def SetStatus(self, status: str) -> None:
        self.connection.execute("UPDATE scan SET status = ?, updated_at = ? WHERE id = 1",
                                (status, NowIso()))
        self.connection.commit()

    def SetModuleStatus(self, module: str, target: str, status: str, error: str | None = None,
                        findingCount: int | None = None, assetCount: int | None = None) -> None:
        Now = NowIso()
        Existing = self.connection.execute(
            "SELECT id, started_at FROM module_run WHERE module = ? AND target = ?",
            (module, target),
        ).fetchone()
        Started = Now if status == "running" else (Existing["started_at"] if Existing else Now)
        Finished = Now if status in FINISHED_STATUSES else None

        if Existing:
            # A clean run clears the previous error
            self.connection.execute(
                "UPDATE module_run SET status = ?, started_at = ?, finished_at = ?, error = ?, "
                "finding_count = COALESCE(?, finding_count), "
                "asset_count = COALESCE(?, asset_count) WHERE id = ?",
                (status, Started, Finished, error, findingCount, assetCount, Existing["id"]),
            )
        else:
            self.connection.execute(
                "INSERT INTO module_run (module, target, status, started_at, finished_at, "
                "finding_count, asset_count, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (module, target, status, Started, Finished, findingCount or 0, assetCount or 0, error),
            )
        self.connection.execute("UPDATE scan SET updated_at = ? WHERE id = 1", (Now,))
        self.connection.commit()

    # Union semantics: re-runs add, never drop
    def AddAssets(self, assets) -> int:
        Now = NowIso()
        Added = 0
        for Item in assets:
            Cursor = self.connection.execute(
                "INSERT OR IGNORE INTO asset (value, kind, source_target, module, "
                "created_at, metadata_json) VALUES (?, ?, ?, ?, ?, ?)",
                (Item.value, Item.kind, Item.source, Item.module, Now, json.dumps(Item.metadata or {})),
            )
            Added += Cursor.rowcount
        self.connection.commit()
        return Added

    # New findings insert; re-observed ones refresh evidence, severity, metadata
    def AddFindings(self, findings) -> int:
        Now = NowIso()
        Added = 0
        for Item in findings:
            Identity = (Item.module, Item.target, Item.title, Item.key)
            Metadata = json.dumps(Item.metadata or {})
            Cursor = self.connection.execute(
                "INSERT OR IGNORE INTO finding (module, target, title, severity, evidence, "
                "created_at, metadata_json, identity) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (Item.module, Item.target, Item.title, Item.severity, Item.evidence, Now, Metadata, Item.key),
            )
            if Cursor.rowcount:
                Added += 1
                continue
            self.connection.execute(
                "UPDATE finding SET severity = ?, evidence = ?, metadata_json = ? "
                "WHERE module = ? AND target = ? AND title = ? AND identity = ?",
                (Item.severity, Item.evidence, Metadata, *Identity),
            )
        self.connection.commit()
        return Added

    def AssetsByKind(self, kind: str) -> list[str]:
        Rows = self.connection.execute(
            "SELECT value FROM asset WHERE kind = ? ORDER BY value", (kind,)).fetchall()
        return [Row["value"] for Row in Rows]

    # (value, kind, module, metadata) for every asset
    def AssetRows(self) -> list[tuple]:
        Rows = self.connection.execute(
            "SELECT value, kind, module, metadata_json FROM asset ORDER BY module, value").fetchall()
        return [(Row["value"], Row["kind"], Row["module"], ParseMetadata(Row["metadata_json"]))
                for Row in Rows]

    def AssetKinds(self) -> list[str]:
        Rows = self.connection.execute("SELECT DISTINCT kind FROM asset ORDER BY kind").fetchall()
        return [Row["kind"] for Row in Rows]

    # (value, kind, source) tuples for context.assets
    def AllAssets(self) -> list[tuple]:
        Rows = self.connection.execute(
            "SELECT value, kind, source_target FROM asset ORDER BY id").fetchall()
        return [(Row["value"], Row["kind"], Row["source_target"]) for Row in Rows]

    def AllFindings(self) -> list[dict]:
        Rows = self.connection.execute("SELECT * FROM finding ORDER BY created_at, id").fetchall()
        return [self.FindingDict(Row) for Row in Rows]

    def ModuleRuns(self) -> list[dict]:
        Rows = self.connection.execute("SELECT * FROM module_run ORDER BY id").fetchall()
        return [dict(Row) for Row in Rows]

    # Raw tool artifact keyed by its scratch-relative path
    def StoreToolOutput(self, name: str, content: bytes) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO tool_output (name, content, size, created_at) VALUES (?, ?, ?, ?)",
            (name, sqlite3.Binary(content), len(content), NowIso()),
        )
        self.connection.commit()

    def ToolOutputNames(self) -> list[str]:
        Rows = self.connection.execute("SELECT name FROM tool_output ORDER BY name").fetchall()
        return [Row["name"] for Row in Rows]

    def ToolOutputContent(self, name: str) -> bytes:
        Row = self.connection.execute(
            "SELECT content FROM tool_output WHERE name = ?", (name,)).fetchone()
        return bytes(Row["content"]) if Row else b""

    # Resume skip set; batch modules use target "*"
    def CompletedModuleTargets(self) -> set:
        Rows = self.connection.execute(
            "SELECT module, target FROM module_run WHERE status = 'completed'").fetchall()
        return {(Row["module"], Row["target"]) for Row in Rows}

    def AssetMetadata(self, kind: str) -> list[dict]:
        Rows = self.connection.execute(
            "SELECT metadata_json FROM asset WHERE kind = ? ORDER BY value", (kind,)).fetchall()
        return [ParseMetadata(Row["metadata_json"]) for Row in Rows]

    def Scan(self) -> dict:
        Row = self.connection.execute("SELECT * FROM scan WHERE id = 1").fetchone()
        return dict(Row) if Row else {}

    def FindingDict(self, row) -> dict:
        return {
            "module":   row["module"],
            "target":   row["target"],
            "title":    row["title"],
            "severity": row["severity"],
            "evidence": row["evidence"],
            "metadata": ParseMetadata(row["metadata_json"]),
        }

    def Close(self) -> None:
        self.connection.close()
