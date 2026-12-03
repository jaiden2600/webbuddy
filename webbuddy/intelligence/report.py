import html
import json
import math
import os
import re
import urllib.parse
from datetime import datetime, timezone

from webbuddy.intelligence.source import AsSource
from webbuddy.intelligence.templates import SECTION_MAP

SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_ORDER = {Severity: Index for Index, Severity in enumerate(SEVERITIES)}

SEVERITY_COLOR = {
    "critical": "#f85149",
    "high":     "#ff7b72",
    "medium":   "#d29922",
    "low":      "#3fb950",
    "info":     "#58a6ff",
}

BRIEF_SECTIONS = ("executive", "targets", "critical")

SURFACE_LABELS = (
    "Exposed VCS / backup / config file",
    "Debug / actuator endpoint",
    "GraphQL endpoint",
    "API documentation",
    "Auth / SSO surface",
    "File upload / import",
    "Admin / internal area",
)

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;font-size:14px;line-height:1.6}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
nav{position:sticky;top:0;background:#161b22;border-bottom:1px solid #30363d;padding:10px 24px;z-index:100;display:flex;gap:20px;flex-wrap:wrap}
nav a{color:#8b949e;font-size:13px}
nav a:hover{color:#e6edf3}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{color:#58a6ff;font-size:24px;margin-bottom:4px}
h2{color:#79c0ff;font-size:18px;margin:32px 0 12px;padding-bottom:8px;border-bottom:1px solid #21262d}
h3{color:#e6edf3;font-size:15px;margin:16px 0 8px}
.meta{color:#8b949e;font-size:12px;margin-bottom:24px}
.tag{background:#21262d;border:1px solid #30363d;border-radius:12px;padding:2px 10px;font-size:12px;color:#8b949e;margin-right:4px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:16px 0}
.metric{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:16px;text-align:center}
.metric .count{font-size:32px;font-weight:700;display:block}
.metric .label{color:#8b949e;font-size:12px}
.risk-banner{padding:12px 20px;border-radius:8px;font-size:16px;font-weight:700;text-align:center;margin:16px 0}
.risk-critical{background:#3d1c1c;border:1px solid #f85149;color:#f85149}
.risk-high{background:#3d2a1c;border:1px solid #ff7b72;color:#ff7b72}
.risk-medium{background:#3d351c;border:1px solid #d29922;color:#d29922}
.risk-low{background:#1c3d22;border:1px solid #3fb950;color:#3fb950}
.risk-info{background:#1c2d3d;border:1px solid #58a6ff;color:#58a6ff}
.card{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:16px;margin:12px 0}
.card-critical{border-left:4px solid #f85149}
.card-high{border-left:4px solid #ff7b72}
.card-medium{border-left:4px solid #d29922}
.card-low{border-left:4px solid #3fb950}
.card-info{border-left:4px solid #58a6ff}
.sev{font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;text-transform:uppercase}
.sev-critical{background:#3d1c1c;color:#f85149}
.sev-high{background:#3d2a1c;color:#ff7b72}
.sev-medium{background:#3d351c;color:#d29922}
.sev-low{background:#1c3d22;color:#3fb950}
.sev-info{background:#1c2d3d;color:#58a6ff}
.score{color:#8b949e;font-size:12px;margin-left:8px}
.card-title{font-size:15px;font-weight:600;color:#e6edf3;margin:6px 0}
.card-target{font-family:monospace;font-size:13px;color:#8b949e;word-break:break-all}
.detail-row{display:flex;gap:8px;margin:6px 0;font-size:13px}
.detail-label{color:#8b949e;min-width:120px;flex-shrink:0}
.detail-val{color:#e6edf3;word-break:break-all}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}
th{background:#161b22;color:#8b949e;font-weight:600;padding:8px 12px;text-align:left;border:1px solid #21262d}
td{padding:8px 12px;border:1px solid #21262d;color:#c9d1d9;vertical-align:top}
tr:hover td{background:#161b22}
.mono{font-family:monospace;font-size:12px}
.path-card{background:#161b22;border:1px solid #21262d;border-radius:8px;padding:16px;margin:12px 0}
.path-steps{margin:8px 0 0}
.step{display:flex;gap:10px;margin:6px 0;align-items:flex-start}
.step-num{background:#21262d;border-radius:50%;width:22px;height:22px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;flex-shrink:0;color:#58a6ff}
.narrative{color:#8b949e;font-size:13px;margin-top:10px;font-style:italic;padding-top:10px;border-top:1px solid #21262d}
.note-box{background:#1c2d3d;border:1px solid #1f6feb;border-radius:8px;padding:12px 16px;font-size:13px;color:#8b949e;margin:8px 0}
.diff-add{color:#3fb950}
.diff-rem{color:#f85149}
.classification-banner{background:#3d1c1c;color:#f85149;text-align:center;padding:6px;font-weight:700;font-size:12px;letter-spacing:3px;position:sticky;top:0;z-index:200}
.report-footer{color:#8b949e;font-size:12px;text-align:center;margin-top:40px;padding:16px;border-top:1px solid #21262d}
.risk-item{display:flex;gap:12px;align-items:flex-start;margin:8px 0;padding:12px;background:#161b22;border-radius:6px;border:1px solid #21262d}
.risk-dot{width:12px;height:12px;border-radius:50%;flex-shrink:0;margin-top:4px}
@media print{nav{display:none}body{background:#fff;color:#000}h1,h2,h3{color:#000}table{border-collapse:collapse}th,td{border:1px solid #ccc}.card,.metric,.path-card{border:1px solid #ccc;background:#fff}.sev{color:#000;border:1px solid #000}.classification-banner{background:#fee;color:#c00;position:static}}
"""


def Escape(text) -> str:
    return html.escape(str(text))


def SeverityBadge(severity: str) -> str:
    Severity = severity.lower()
    return f'<span class="sev sev-{Severity}">{Escape(severity.upper())}</span>'


def RiskClass(rating: str) -> str:
    Rating = rating.lower()
    return f"risk-{Rating}" if Rating in SEVERITY_COLOR else "risk-info"


def DetailRow(label: str, value: str, extra: str = "") -> str:
    # value must already be escaped
    return (f'<div class="detail-row"><span class="detail-label">{Escape(label)}</span>'
            f'<span class="detail-val{extra}">{value}</span></div>')


def CommandBlock(target: dict) -> str:
    Commands = [Action["command"] for Action in target.get("actions", []) if Action.get("command")]
    if not Commands:
        return ""
    Commands = "\n".join(Commands[:3])
    return DetailRow("Run next", f'<pre style="margin:0;white-space:pre-wrap">{Escape(Commands)}</pre>')


def SeverityMetrics(counts: dict) -> str:
    Metrics = ""
    for Severity in SEVERITIES:
        Metrics += (f'<div class="metric">'
                    f'<span class="count" style="color:{SEVERITY_COLOR[Severity]}">{counts.get(Severity, 0)}</span>'
                    f'<span class="label">{Severity.capitalize()}</span>'
                    f'</div>')
    return Metrics


def SvgDonut(counts: dict) -> str:
    Segments = [(Severity.capitalize(), counts.get(Severity, 0), SEVERITY_COLOR[Severity])
                for Severity in SEVERITIES]
    Total = sum(Count for Label, Count, Color in Segments)
    if Total == 0:
        return ""
    OuterRadius, InnerRadius, CenterX, CenterY = 75, 48, 90, 90

    def Point(degrees: float, radius: float) -> str:
        Radians = math.radians(degrees - 90)
        return f"{CenterX + radius * math.cos(Radians):.2f},{CenterY + radius * math.sin(Radians):.2f}"

    Paths = []
    Angle = 0.0
    for Label, Count, Color in Segments:
        if Count == 0:
            continue
        Sweep = 359.99 if Count == Total else 360.0 * Count / Total
        LargeArc = 1 if Sweep > 180 else 0
        Paths.append(f'<path d="M {Point(Angle, OuterRadius)} A {OuterRadius} {OuterRadius} 0 {LargeArc} 1 '
                     f'{Point(Angle + Sweep, OuterRadius)} L {Point(Angle + Sweep, InnerRadius)} '
                     f'A {InnerRadius} {InnerRadius} 0 {LargeArc} 0 {Point(Angle, InnerRadius)} Z" '
                     f'fill="{Color}"/>')
        Angle += Sweep

    Legend = ""
    LegendY = 22
    for Label, Count, Color in Segments:
        if Count:
            Legend += (f'<rect x="195" y="{LegendY - 11}" width="11" height="11" fill="{Color}" rx="2"/>'
                       f'<text x="212" y="{LegendY}" fill="#c9d1d9" font-family="sans-serif" font-size="12">'
                       f'{Label}: {Count}</text>')
            LegendY += 20

    return (f'<svg viewBox="0 0 340 185" xmlns="http://www.w3.org/2000/svg" '
            f'style="max-width:340px;margin:12px 0">'
            f'{"".join(Paths)}'
            f'<text x="{CenterX}" y="{CenterY + 6}" text-anchor="middle" fill="#e6edf3" '
            f'font-family="sans-serif" font-size="20" font-weight="bold">{Total}</text>'
            f'<text x="{CenterX}" y="{CenterY + 22}" text-anchor="middle" fill="#8b949e" '
            f'font-family="sans-serif" font-size="11">findings</text>'
            f'{Legend}</svg>')


class ReportGenerator:
    def __init__(self, source,
                 sections: list[str] | None = None,
                 isBrief: bool = False,
                 template: dict | None = None,
                 rank: int | None = None):
        self.source = AsSource(source)
        self.isbrief = isBrief
        self.rank = rank
        self.template = template or {}
        # Template sections override explicit ones
        Sections = self.template.get("sections") or sections
        self.sections = {SECTION_MAP.get(Name, Name) for Name in Sections} if Sections else None

    def Collect(self) -> dict:
        Data: dict = {}

        State = self.source.Json("state.json") or {}
        Data["target"] = State.get("target", "unknown")
        Data["created_at"] = State.get("created_at", "")
        Data["tags"] = State.get("tags") or []
        Data["notes"] = State.get("notes") or ""
        Data["modules"] = State.get("modules") or {}

        Correlation = self.source.Json("correlation.json") or {}
        Data["findings"] = Correlation.get("findings") or self.source.Json("findings.json") or []
        Data["attack_paths"] = Correlation.get("attack_paths", [])
        Data["priority_targets"] = Correlation.get("priority_targets", [])
        Data["summary"] = Correlation.get("summary", {})

        Data["subdomains"] = self.source.Lines("subdomains.txt")
        Data["live_hosts"] = self.source.Lines("live_hosts.txt")
        Data["endpoints"] = self.source.Lines("endpoints.txt")
        Data["parameters"] = self.source.Lines("parameters.txt")
        Data["api_endpoints"] = self.source.Lines("api_endpoints.txt")
        Data["technology"] = self.source.Lines("technology.txt")
        Data["cloud_buckets"] = self.source.Lines("buckets.txt")

        Data["diff"] = self.source.Json("diff_report.json")
        Data["profile"] = self.source.Json("profile.json")
        Data["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return Data

    def Generate(self, format: str | None = None, data: dict | None = None) -> str:
        Data = self.Filter(data if data is not None else self.Collect())
        Format = format or self.template.get("format") or "html"
        IsBugBounty = self.template.get("name") == "bugbounty"
        if Format == "mcp":
            return self.GenerateMcp(Data)
        if Format == "sarif":
            return self.GenerateSarif(Data)
        if Format == "json":
            return json.dumps(Data, indent=2, default=str)
        if Format in ("md", "markdown", "txt"):
            return self.GenerateBugBounty(Data, "md") if IsBugBounty else self.GenerateMarkdown(Data)
        return self.GenerateBugBounty(Data, "html") if IsBugBounty else self.GenerateHtml(Data)

    def Save(self, path: str, format: str | None = None) -> None:
        Content = self.Generate(format)
        TemporaryPath = path + ".tmp"
        with open(TemporaryPath, "w", encoding="utf-8") as File:
            File.write(Content)
        os.replace(TemporaryPath, path)

    def Filter(self, data: dict) -> dict:
        Findings = data["findings"]
        Severities = (self.template.get("findings") or {}).get("include_severity")
        if Severities:
            Findings = [Finding for Finding in Findings if Finding.get("severity", "info") in Severities]
        # Single finding deep-dive
        if self.rank is not None:
            Findings = [Finding for Finding in Findings if Finding.get("rank") == self.rank]
        if Findings is not data["findings"]:
            return {**data, "findings": Findings}
        return data

    def ShouldShow(self, option: str) -> bool:
        return bool((self.template.get("findings") or {}).get(option, True))

    def ShouldInclude(self, section: str) -> bool:
        if self.isbrief and section not in BRIEF_SECTIONS:
            return False
        return self.sections is None or section in self.sections

    def GenerateSarif(self, data: dict) -> str:
        # SARIF 2.1.0: one rule per finding type, one result per finding
        from webbuddy import __version__

        Rules: dict = {}
        Results = []
        for Finding in data.get("findings", []):
            Severity = Finding.get("severity", "info")
            RuleId = SarifRuleId(Finding)
            if RuleId not in Rules:
                Rules[RuleId] = {
                    "id": RuleId,
                    "name": RuleId,
                    "shortDescription": {"text": SarifRuleName(Finding)},
                    "defaultConfiguration": {"level": SarifLevel(Severity)},
                }
            Target = Finding.get("target") or ""
            Details = Finding.get("details")
            Result = {
                "ruleId":  RuleId,
                "level":   SarifLevel(Severity),
                "message": {"text": Finding.get("title", "") + (f" - {Details}" if Details else "")},
                "properties": {
                    "severity":   Severity,
                    "score":      Finding.get("score", 0),
                    "confidence": Finding.get("confidence", ""),
                    "kev":        bool(Finding.get("kev")),
                    "epss":       (Finding.get("score_breakdown") or {}).get("epss"),
                },
            }
            if Target:
                Result["locations"] = [{
                    "physicalLocation": {"artifactLocation": {"uri": Target}}
                }]
            Results.append(Result)

        Document = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "Web Buddy",
                    "informationUri": "https://github.com/",
                    "version": __version__,
                    "rules": list(Rules.values()),
                }},
                "results": Results,
            }],
        }
        return json.dumps(Document, indent=2, default=str)

    def GenerateMcp(self, data: dict) -> str:
        # Agent worklist: findings triaged by confidence, no asset inventories
        Triage: dict[str, list] = {"confirmed": [], "probable": [], "leads": []}
        for Finding in data.get("findings", []):
            Confidence = Finding.get("confidence", "probable")
            Bucket = Confidence if Confidence in ("confirmed", "probable") else "leads"
            Triage[Bucket].append({
                "rank":            Finding.get("rank"),
                "severity":        Finding.get("severity", "info"),
                "score":           Finding.get("score", 0),
                "title":           Finding.get("title", ""),
                "target":          Finding.get("target", ""),
                "kev":             bool(Finding.get("kev")),
                "cluster_count":   Finding.get("cluster_count", 1),
                "score_breakdown": Finding.get("score_breakdown", {}),
                "next_action":     Finding.get("next_action"),
            })

        Queue = [{
            "rank":                Target.get("rank"),
            "host":                Target.get("host", ""),
            "score":               Target.get("score", 0),
            "severity":            Target.get("severity", "info"),
            "confidence":          Target.get("confidence", "probable"),
            "behind_cdn":          Target.get("behind_cdn", False),
            "why":                 Target.get("why", []),
            "signals":             Target.get("signals", []),
            "recommended_modules": Target.get("recommended_modules", []),
            "actions":             Target.get("actions", []),
        } for Target in data.get("priority_targets", [])]

        Paths = [{
            "id":        Path.get("id"),
            "title":     Path.get("title", ""),
            "score":     Path.get("score", 0),
            "host":      Path.get("host", ""),
            "narrative": Path.get("narrative", ""),
            "steps":     Path.get("steps", []),
        } for Path in data.get("attack_paths", [])]

        return json.dumps({
            "schema":         "webbuddy.mcp.v1",
            "target":         data.get("target", ""),
            "generated_at":   data.get("generated_at", ""),
            "summary":        data.get("summary", {}),
            "target_queue":   Queue,
            "attack_paths":   Paths,
            "findings":       Triage,
            "open_questions": OpenQuestions(data),
        }, indent=2, default=str)

    def GenerateBugBounty(self, data: dict, format: str = "md") -> str:
        Findings = data["findings"]
        if not Findings:
            return "No matching findings."

        Finding = Findings[0]
        Severity = Finding.get("severity", "info")
        Title = Finding.get("title", "Untitled")
        Score = Finding.get("score", 0)
        Target = Finding.get("target", "")
        Details = Finding.get("details", "")
        Rules = ", ".join(Finding.get("correlated_rules", [])) or "base"
        References = FindingReferences(Finding) if self.ShouldShow("include_references") else []
        IsEvidence = self.ShouldShow("include_evidence")
        Date = data["generated_at"][:10]

        # Matching attack path gives the reproduction steps
        Host = UrlHost(Target).lower()
        Steps = []
        for Path in data.get("attack_paths", []):
            if Path.get("host", "").lower() == Host:
                Steps = Path.get("steps", [])
                break

        if format == "md":
            Lines = [
                f"# Bug Report: {Title}",
                "",
                f"**Severity:** {Severity.upper()}  ",
                f"**Score:** {Score:.1f}  ",
                f"**Asset:** `{Target}`  ",
                f"**Date:** {Date}",
                "",
                "## Summary",
                "",
                Details or "See evidence below.",
                "",
            ]
            if Steps:
                Lines += ["## Steps to Reproduce", ""]
                for Step in Steps:
                    Lines.append(f"{Step.get('step', '')}. [{Step.get('type', '')}] {Step.get('finding', '')}")
                Lines.append("")
            if IsEvidence:
                Lines += [
                    "## Evidence",
                    "",
                    "```",
                    f"Asset:   {Target}",
                    f"Detail:  {Details}",
                    f"Rules:   {Rules}",
                    f"Score:   {Score:.1f}",
                    "```",
                    "",
                ]
                if Finding.get("evidence"):
                    Lines += ["```", Finding["evidence"], "```", ""]
            if References:
                Lines += ["## References", ""]
                Lines += [f"- {Reference}" for Reference in References]
                Lines.append("")
            return "\n".join(Lines)

        StepsHtml = ""
        if Steps:
            StepsHtml = ("<h3>Steps to Reproduce</h3><ol style='color:#c9d1d9;line-height:1.8'>"
                         + "".join(f"<li>[{Escape(Step.get('type', ''))}] {Escape(Step.get('finding', ''))}</li>"
                                   for Step in Steps)
                         + "</ol>")
        EvidenceHtml = ""
        if IsEvidence:
            Raw = f"\n\n{Finding['evidence']}" if Finding.get("evidence") else ""
            EvidenceHtml = ("<h3>Evidence</h3>"
                            "<pre style=\"background:#161b22;border:1px solid #21262d;border-radius:6px;"
                            "padding:12px;overflow-x:auto;font-size:12px;color:#8b949e;white-space:pre-wrap\">"
                            f"Asset:   {Escape(Target)}\nDetail:  {Escape(Details)}\n"
                            f"Rules:   {Escape(Rules)}\nScore:   {Score:.1f}{Escape(Raw)}</pre>")
        ReferencesHtml = ""
        if References:
            ReferencesHtml = ("<h3>References</h3><ul>"
                              + "".join(f'<li><a href="{Escape(Reference)}" target="_blank">{Escape(Reference)}</a></li>'
                                        for Reference in References)
                              + "</ul>")
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Bug Report: {Escape(Title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<h1>Bug Report</h1>
<div class="card card-{Escape(Severity)}">
  <div style="display:flex;gap:10px;align-items:center">{SeverityBadge(Severity)}
    <span class="score">score={Score:.1f}</span></div>
  <div class="card-title">{Escape(Title)}</div>
  <div class="card-target">{Escape(Target)}</div>
</div>
<h3>Summary</h3>
<p style="color:#c9d1d9">{Escape(Details or "See evidence below.")}</p>
{StepsHtml}
{EvidenceHtml}
{ReferencesHtml}
<div class="report-footer">Generated by Web Buddy &mdash; {Escape(Date)}</div>
</main>
</body>
</html>"""

    def GenerateMarkdown(self, data: dict) -> str:
        Lines: list[str] = [f"# Web Buddy Report: {data['target']}"]
        Tags = ", ".join(data["tags"])
        Lines.append(f"Generated: {data['generated_at'][:10]}" + (f" | Tags: {Tags}" if Tags else ""))
        if data["notes"]:
            Lines.append(f"> {data['notes']}")
        Lines.append("")

        Sections = [
            ("executive", self.MarkdownExecutive),
            ("targets",   self.MarkdownTargets),
            ("surface",   self.MarkdownSurface),
            ("critical",  self.MarkdownCritical),
            ("paths",     self.MarkdownPaths),
            ("vulns",     self.MarkdownVulns),
            ("assets",    self.MarkdownAssets),
            ("meta",      self.MarkdownMeta),
            ("diff",      self.MarkdownDiff),
        ]
        for Section, Render in Sections:
            if self.ShouldInclude(Section):
                Lines += Render(data)
        return "\n".join(Lines)

    def MarkdownExecutive(self, data: dict) -> list[str]:
        Findings = data["findings"]
        Counts = SeverityCounts(Findings)
        Lines = ["## Executive Summary", ""]
        Summary = data.get("summary") or {}
        if Summary.get("text"):
            Lines += [Summary["text"], ""]
        Lines += [f"**Overall Risk: {OverallRisk(Findings)}**", ""]
        Parts = [f"{Counts[Severity]} {Severity}" for Severity in SEVERITIES if Counts.get(Severity)]
        Lines.append("Findings: " + ", ".join(Parts) if Parts else "No findings identified.")
        Lines += ["", "**Recon at a glance:**"]
        Lines += [f"- {Label}: {Count}" for Label, Count in StatItems(data)]
        Lines.append("")
        return Lines

    def MarkdownSurface(self, data: dict) -> list[str]:
        Groups = SurfaceGroups(data)
        if not Groups:
            return []
        Lines = ["## API & Interesting Surface", "",
                 "High-value endpoints worth poking first (full lists via `webbuddy export`).", ""]
        for Label, Findings, Hosts, Action in Groups:
            Lines.append(f"- **{Label}** ({Findings[0].get('severity', 'info').upper()}) on {', '.join(Hosts[:6])}"
                         + (f" - {Action}" if Action else ""))
        Lines.append("")
        return Lines

    def MarkdownTargets(self, data: dict) -> list[str]:
        Targets = data.get("priority_targets") or DeriveTargets(data)
        if not Targets:
            return []
        Lines = [f"## Where to Start ({len(Targets)})", "",
                 "Hosts ranked by exploitability - start at the top.", ""]
        for Target in Targets[:12]:
            Severity = Target.get("severity", "info").upper()
            Confidence = Target.get("confidence", "probable")
            Lines.append(f"### [{Target.get('rank', '')}] {Target.get('host', '')} "
                         f"({Severity}, {Confidence}, priority {Target.get('score', 0):.0f})")
            Lines.append(f"- **Why:** {'; '.join(Target.get('why', [])) or 'Multiple findings on this host'}")
            Lines.append(f"- **Do next:** {Target.get('recommended_action', '')}")
            Actions = [Action for Action in Target.get("actions", []) if Action.get("command")]
            if Actions:
                Lines.append("- **Run next:**")
                Lines += [f"  - `{Action['command']}`" for Action in Actions[:3]]
            Lines.append(f"- **Findings:** {Target.get('finding_count', 0)}")
            Lines.append("")
        return Lines

    def MarkdownCritical(self, data: dict) -> list[str]:
        Severe = SevereFindings(data["findings"])
        if not Severe:
            return []
        Lines = [f"## Critical & High Findings ({len(Severe)})", ""]
        for Finding in Severe[:50]:
            Lines.append(f"### [{Finding.get('rank', '')}] {Finding.get('title', '')}")
            Lines.append(f"**Severity:** {Finding.get('severity', 'info').upper()} | "
                         f"**Confidence:** {Finding.get('confidence', 'probable')} | "
                         f"**Score:** {Finding.get('score', 0):.1f}")
            Lines.append(f"**Asset:** `{Finding.get('target', '')}`")
            if Finding.get("details") and self.ShouldShow("include_evidence"):
                Lines.append(f"**Evidence:** {Finding['details']}")
            Lines.append(f"**Impact:** {Impact(Finding)}")
            if self.ShouldShow("include_remediation"):
                Lines.append(f"**Recommendation:** {Recommendation(Finding)}")
            References = FindingReferences(Finding)
            if References and self.ShouldShow("include_references"):
                Lines.append(f"**References:** {', '.join(References)}")
            Lines.append("")
        return Lines

    def MarkdownPaths(self, data: dict) -> list[str]:
        Paths = data["attack_paths"]
        if not Paths:
            return []
        Lines = [f"## Attack Paths ({len(Paths)})", ""]
        for Path in Paths:
            Lines.append(f"### {Path.get('title', 'Attack Path')} (score={Path.get('score', 0):.0f})")
            for Step in Path.get("steps", []):
                Lines.append(f"  {Step.get('step', '')}. [{Step.get('type', '')}] {Step.get('finding', '')}")
            if Path.get("narrative"):
                Lines.append(f"> {Path['narrative']}")
            Lines.append("")
        return Lines

    def MarkdownVulns(self, data: dict) -> list[str]:
        Findings = data["findings"]
        if not Findings:
            return []
        Lines = ["## Vulnerability Summary", "", "| Rank | Severity | Score | Title | Asset |",
                 "|------|----------|-------|-------|-------|"]
        for Finding in Findings[:100]:
            Title = MarkdownCell(Finding.get("title", "")[:50])
            Target = MarkdownCell(Finding.get("target", "")[:40])
            Lines.append(f"| {Finding.get('rank', '')} | {Finding.get('severity', 'info')} | "
                         f"{Finding.get('score', 0):.1f} | {Title} | {Target} |")
        Lines.append("")
        return Lines

    def MarkdownAssets(self, data: dict) -> list[str]:
        Lines = ["## Asset Inventory", ""]
        Lines += [f"- {Label}: {Count}" for Label, Count in StatItems(data)]
        Lines.append("")
        return Lines

    def MarkdownMeta(self, data: dict) -> list[str]:
        Modules = data.get("modules", {})
        if not Modules:
            return []
        Lines = ["## Reconnaissance Metadata", ""]
        for Name, Run in Modules.items():
            Summary = ModuleSummary(Run.get("results") or {})
            Lines.append(f"- **{Name}**: {Run.get('status', 'unknown')}" + (f" - {Summary}" if Summary else ""))
        Lines.append("")
        return Lines

    def MarkdownDiff(self, data: dict) -> list[str]:
        Diff = data.get("diff")
        if not Diff:
            return []
        Lines = ["## Changes Since Last Scan", ""]
        for Section, Changes in Diff.items():
            if not isinstance(Changes, dict):
                continue
            Added = Changes.get("added", [])
            Removed = Changes.get("removed", [])
            if Added or Removed:
                Lines.append(f"**{Section}:** +{len(Added)} -{len(Removed)}")
        Lines.append("")
        return Lines

    def GenerateHtml(self, data: dict) -> str:
        Style = self.template.get("style") or {}
        IsExecutive = self.template.get("name") == "executive"

        Sections: list[tuple[str, str, str]] = []
        Renderers = [
            ("executive", "Executive Summary", self.HtmlExecutiveBusiness if IsExecutive else self.HtmlExecutive),
            ("targets",   "Where to Start",            self.HtmlTargets),
            ("surface",   "API & Interesting Surface", self.HtmlSurface),
            ("profile",   "Target Profile",            self.HtmlProfile),
            ("critical",  "Critical & High",           self.HtmlCritical),
            ("paths",     "Attack Paths",              self.HtmlPaths),
            ("vulns",     "Vulnerability Summary",     self.HtmlVulns),
            ("assets",    "Asset Inventory",           self.HtmlAssets),
            ("meta",      "Recon Metadata",            self.HtmlMeta),
            ("diff",      "Changes",                   self.HtmlDiff),
        ]
        for Section, Label, Render in Renderers:
            if self.ShouldInclude(Section):
                Content = Render(data)
                if Content:
                    Sections.append((Section, Label, Content))

        Nav = "".join(f'<a href="#{Section}">{Escape(Label)}</a>' for Section, Label, Content in Sections)
        Body = "".join(f'<section id="{Section}">{Content}</section>' for Section, Label, Content in Sections)

        Target = Escape(data["target"])
        Date = Escape(data["generated_at"][:19].replace("T", " ") + " UTC")
        Tags = "".join(f'<span class="tag">{Escape(Tag)}</span>' for Tag in data["tags"])
        Created = Escape((data.get("created_at") or "")[:10])
        Header = Escape(Style.get("header", "Intelligence Report"))
        Footer = Escape(Style.get("footer", "Generated by Web Buddy"))
        Classification = Style.get("classification", "")

        Banner = f'<div class="classification-banner">{Escape(Classification)}</div>' if Classification else ""
        NavHtml = f"<nav>{Nav}</nav>" if Nav else ""
        NoteHtml = f'<div class="note-box">{Escape(data["notes"])}</div>' if data.get("notes") else ""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{Header} &mdash; {Target}</title>
<style>{CSS}</style>
</head>
<body>
{Banner}
{NavHtml}
<main>
<h1>{Header}</h1>
<p class="meta">Target: <strong>{Target}</strong> &nbsp;|&nbsp; Scan started: {Created} &nbsp;|&nbsp; Report generated: {Date} &nbsp;{Tags}</p>
{NoteHtml}
{Body}
<div class="report-footer">{Footer}</div>
</main>
</body>
</html>"""

    def HtmlExecutive(self, data: dict) -> str:
        Findings = data["findings"]
        Rating = OverallRisk(Findings)
        StatGrid = "".join(
            f'<div class="metric"><span class="count">{Count}</span>'
            f'<span class="label">{Escape(Label)}</span></div>'
            for Label, Count in StatItems(data)
        )
        Summary = data.get("summary") or {}
        SummaryHtml = (f'<p style="color:#c9d1d9;font-size:14px;margin:10px 0 4px">{Escape(Summary["text"])}</p>'
                       if Summary.get("text") else "")
        return (f"<h2>Executive Summary</h2>"
                f'<div class="risk-banner {RiskClass(Rating)}">Overall Risk: {Rating}</div>'
                f"{SummaryHtml}"
                f"<h3>Findings by severity</h3>"
                f'<div class="grid">{SeverityMetrics(SeverityCounts(Findings))}</div>'
                f"<h3>Reconnaissance at a glance</h3>"
                f'<div class="grid">{StatGrid}</div>')

    def HtmlExecutiveBusiness(self, data: dict) -> str:
        Findings = data["findings"]
        Counts = SeverityCounts(Findings)
        Rating = OverallRisk(Findings)

        RiskItems = ""
        for Finding in SevereFindings(Findings)[:5]:
            Color = SEVERITY_COLOR.get(Finding.get("severity", "info"), SEVERITY_COLOR["info"])
            RiskItems += (f'<div class="risk-item">'
                          f'<span class="risk-dot" style="background:{Color}"></span>'
                          f'<div><strong>{Escape(Finding.get("title", ""))}</strong><br>'
                          f'<span style="color:#8b949e;font-size:13px">{Escape(ImpactBusiness(Finding))}<br>'
                          f'{Escape(Finding.get("target", "")[:60])}</span></div>'
                          f'</div>')

        return (f"<h2>Executive Summary</h2>"
                f'<div class="grid">{SeverityMetrics(Counts)}</div>'
                f'<div class="risk-banner {RiskClass(Rating)}">Overall Risk: {Rating}</div>'
                f'<div style="display:flex;gap:24px;flex-wrap:wrap;align-items:flex-start">'
                f'<div>{SvgDonut(Counts)}</div>'
                f'<div style="flex:1;min-width:200px">'
                f'<p style="color:#8b949e;font-size:13px;margin:12px 0">{Escape(SurfaceSummary(data))}</p>'
                + (f"<h3>Key Risks</h3>{RiskItems}" if RiskItems else "")
                + "</div></div>")

    def HtmlTargets(self, data: dict) -> str:
        Targets = data.get("priority_targets") or DeriveTargets(data)
        if not Targets:
            return ""
        Cards = ""
        for Target in Targets[:12]:
            Severity = Target.get("severity", "info")
            Why = Escape("; ".join(Target.get("why", [])) or "Multiple findings on this host")
            Chain = " &middot; in attack chain" if Target.get("in_attack_path") else ""
            Cdn = ' &middot; <span style="color:#d29922">behind WAF</span>' if Target.get("behind_cdn") else ""
            Cards += (
                f'<div class="card card-{Escape(Severity)}">'
                f'<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
                f'{SeverityBadge(Severity)} <span class="score">#{Target.get("rank", "")} &middot; '
                f'priority={Target.get("score", 0):.0f} &middot; {Escape(Target.get("confidence", "probable"))} &middot; '
                f'{Target.get("finding_count", 0)} findings{Chain}{Cdn}</span></div>'
                f'<div class="card-title mono">{Escape(Target.get("host", ""))}</div>'
                f'{DetailRow("Why it matters", Why)}'
                f'{DetailRow("Do this next", Escape(Target.get("recommended_action", "")))}'
                f'{CommandBlock(Target)}'
                f'</div>'
            )
        Intro = ('<p style="color:#8b949e;font-size:13px;margin:6px 0">'
                 'Hosts ranked by exploitability &mdash; start at the top. '
                 'Commands are copy-pasteable; the full machine worklist is in <span class="mono">--format mcp</span>.</p>')
        return f"<h2>Where to Start ({len(Targets)})</h2>{Intro}{Cards}"

    def HtmlProfile(self, data: dict) -> str:
        Parts = []
        Profile = data.get("profile") or {}

        Surface = Profile.get("surface_summary", {})
        Columns = [
            ("Subdomains",    Surface.get("total_subdomains", len(data["subdomains"]))),
            ("Endpoints",     Surface.get("total_endpoints",  len(data["endpoints"]))),
            ("Parameters",    Surface.get("total_parameters", len(data["parameters"]))),
            ("API Endpoints", Surface.get("api_endpoints",    len(data["api_endpoints"]))),
            ("Cloud Assets",  Surface.get("cloud_assets",     len(data["cloud_buckets"]))),
            ("Unique IPs",    Surface.get("unique_ips", "-")),
        ]
        Parts.append("<h3>Attack Surface</h3><table><tr>"
                     + "".join(f"<th>{Escape(Label)}</th>" for Label, Value in Columns)
                     + "</tr><tr>"
                     + "".join(f"<td style='text-align:center'>{Escape(Value)}</td>" for Label, Value in Columns)
                     + "</tr></table>")

        Environments = Profile.get("environments", {})
        if any(Environments.values()):
            Rows = ""
            for Environment, Hosts in Environments.items():
                if not Hosts:
                    continue
                Examples = ", ".join(Hosts[:3]) + (" ..." if len(Hosts) > 3 else "")
                Rows += (f"<tr><td>{Escape(Environment)}</td><td style='text-align:center'>{len(Hosts)}</td>"
                         f"<td class='mono' style='color:#8b949e'>{Escape(Examples)}</td></tr>")
            Parts.append("<h3>Environment Breakdown</h3>"
                         f"<table><tr><th>Environment</th><th>Count</th><th>Examples</th></tr>{Rows}</table>")

        Technology = Profile.get("technology_stack", {})
        if Technology:
            Attributes = [
                ("Primary Framework", Technology.get("primary_framework")),
                ("Primary Language",  Technology.get("primary_language")),
                ("Web Servers",       CountList(Technology.get("web_servers"), 5)),
                ("Cloud Providers",   CountList(Technology.get("cloud_providers"))),
                ("CDN / WAF",         CountList(Technology.get("cdn_waf"), 3)),
                ("Notable Services",  ", ".join(Technology.get("notable_services") or [])),
            ]
            Rows = "".join(f"<tr><td>{Escape(Label)}</td><td>{Escape(Value)}</td></tr>"
                           for Label, Value in Attributes if Value)
            if Rows:
                Parts.append(f"<h3>Technology Stack</h3><table><tr><th>Attribute</th><th>Value</th></tr>{Rows}</table>")

        Posture = Profile.get("security_posture", {})
        if Posture:
            Indicators = [
                ("HTTPS Adoption",          f"{Posture.get('https_percentage', 0):.1f}%"),
                ("HTTP-only Hosts",         Posture.get("http_only_count", 0)),
                ("Exposed Internal Assets", Posture.get("exposed_internal_count", 0)),
                ("Outdated Software",       Posture.get("outdated_software_count", 0)),
                ("Open Admin Panels",       Posture.get("open_admin_panels", 0)),
            ]
            Rows = "".join(f"<tr><td>{Escape(Label)}</td><td>{Escape(Value)}</td></tr>" for Label, Value in Indicators)
            Parts.append(f"<h3>Security Posture</h3><table><tr><th>Indicator</th><th>Value</th></tr>{Rows}</table>")

        Valuable = Profile.get("high_value_targets", [])
        if Valuable:
            Rows = ""
            for Target in Valuable[:20]:
                Rows += (f"<tr><td>{SeverityBadge(Target.get('priority', 'info'))}</td>"
                         f"<td style='color:#8b949e'>{Escape(Target.get('type', ''))}</td>"
                         f"<td class='mono'>{Escape(Target.get('asset', ''))}</td>"
                         f"<td style='color:#8b949e'>{Escape(Target.get('reason', ''))}</td></tr>")
            Parts.append(f"<h3>High-Value Targets ({len(Valuable)})</h3>"
                         f"<table><tr><th>Priority</th><th>Type</th><th>Asset</th><th>Reason</th></tr>{Rows}</table>")

        Patterns = Profile.get("naming_patterns", [])
        if Patterns:
            Parts.append("<h3>Naming Patterns</h3>")
            for Pattern in Patterns:
                Examples = Escape(", ".join(Pattern.get("examples", [])[:4]))
                Predictions = Escape(", ".join(Pattern.get("predictions", [])[:4]))
                Parts.append("<div class='card'>"
                             f"<div class='card-title'>{Escape(Pattern.get('pattern', ''))}</div>"
                             + DetailRow("Examples", Examples, " mono")
                             + (DetailRow("Predicted", f"<span style='color:#d29922'>{Predictions}</span>", " mono")
                                if Predictions else "")
                             + "</div>")

        TechnologyLines = [Line for Line in data["technology"] if Line.strip()][:50]
        if TechnologyLines and not Technology:
            Rows = ""
            for Line in TechnologyLines:
                Columns = Line.split(None, 2)
                if len(Columns) >= 2:
                    Rows += (f"<tr><td class='mono'>{Escape(Columns[0])}</td>"
                             f"<td>{Escape(Columns[1])}</td>"
                             f"<td>{Escape(' '.join(Columns[2:]))}</td></tr>")
            if Rows:
                Parts.append("<h3>Technology Fingerprint</h3>"
                             f"<table><tr><th>Host</th><th>Status</th><th>Technologies</th></tr>{Rows}</table>")

        Buckets = [Line for Line in data["cloud_buckets"] if Line.strip()]
        if Buckets:
            Rows = "".join(f"<tr><td class='mono'>{Escape(Bucket)}</td></tr>" for Bucket in Buckets[:20])
            Parts.append(f"<h3>Cloud Footprint</h3><table><tr><th>Bucket</th></tr>{Rows}</table>")
            if len(Buckets) > 20:
                Parts.append(f"<p style='color:#8b949e;font-size:12px'>... and {len(Buckets) - 20} more</p>")

        return "<h2>Target Profile</h2>" + "".join(Parts)

    def HtmlCritical(self, data: dict) -> str:
        Severe = SevereFindings(data["findings"])
        if not Severe:
            return ""
        IsEvidence = self.ShouldShow("include_evidence")
        IsRemediation = self.ShouldShow("include_remediation")
        IsReferences = self.ShouldShow("include_references")

        Cards = ""
        for Finding in Severe[:50]:
            Severity = Finding.get("severity", "info")
            Rules = Escape(", ".join(Finding.get("correlated_rules", [])) or "base")
            Rows = ""
            if IsEvidence and Finding.get("details"):
                Rows += DetailRow("Evidence", Escape(Finding["details"]))
            Rows += DetailRow("Impact", Escape(Impact(Finding)))
            if IsRemediation:
                Rows += DetailRow("Recommendation", Escape(Recommendation(Finding)))
            if Finding.get("related"):
                Rows += DetailRow("Related asset", Escape(Finding["related"][0].get("target", "")), " mono")
            References = FindingReferences(Finding) if IsReferences else []
            if References:
                Rows += DetailRow("References", " ".join(
                    f'<a href="{Escape(Reference)}" target="_blank">{Escape(Reference[:50])}</a>'
                    for Reference in References))
            if IsEvidence and Finding.get("evidence"):
                Rows += ("<details><summary>Request / Response</summary>"
                         f"<pre class='mono' style='white-space:pre-wrap;font-size:12px'>{Escape(Finding['evidence'])}</pre></details>")

            Cards += (
                f'<div class="card card-{Escape(Severity)}">'
                f'<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
                f'{SeverityBadge(Severity)} <span class="score">#{Finding.get("rank", "")} &middot; '
                f'score={Finding.get("score", 0):.1f} &middot; {Escape(Finding.get("confidence", "probable"))} &middot; '
                f'rules={Rules}</span>'
                f'</div>'
                f'<div class="card-title">{Escape(Finding.get("title", ""))}</div>'
                f'<div class="card-target">{Escape(Finding.get("target", ""))}</div>'
                f'{Rows}'
                f'</div>'
            )
        return f"<h2>Critical &amp; High Findings ({len(Severe)})</h2>{Cards}"

    def HtmlPaths(self, data: dict) -> str:
        Paths = data["attack_paths"]
        if not Paths:
            return ""
        Html = f"<h2>Attack Paths ({len(Paths)})</h2>"
        for Path in Paths:
            Narrative = Escape(Path.get("narrative", ""))
            Badge = ' <span class="score">cross-host</span>' if Path.get("cross_host") else ""
            Steps = ""
            for Step in Path.get("steps", []):
                Host = Escape(Step.get("host", ""))
                HostTag = f' <span class="mono" style="color:#8b949e;font-size:11px">@ {Host}</span>' if Host else ""
                Steps += (f'<div class="step">'
                          f'<span class="step-num">{Escape(Step.get("step", ""))}</span>'
                          f'<div><span style="color:#58a6ff;font-size:12px">[{Escape(Step.get("type", ""))}]</span> '
                          f'{Escape(Step.get("finding", ""))}{HostTag}</div>'
                          f'</div>')
            Html += (f'<div class="path-card">'
                     f'<strong>{Escape(Path.get("title", "Attack Path"))}</strong> '
                     f'<span class="score">score={Path.get("score", 0):.0f}</span>{Badge}'
                     f'<div class="path-steps">{Steps}</div>'
                     + (f'<div class="narrative">{Narrative}</div>' if Narrative else "")
                     + "</div>")
        return Html

    def HtmlVulns(self, data: dict) -> str:
        Findings = data["findings"]
        if not Findings:
            return ""
        Rows = ""
        for Finding in Findings[:50]:
            Rows += (f"<tr><td>{Escape(Finding.get('rank', ''))}</td>"
                     f"<td>{SeverityBadge(Finding.get('severity', 'info'))}</td>"
                     f"<td>{Finding.get('score', 0):.1f}</td>"
                     f"<td>{Escape(Finding.get('title', ''))}</td>"
                     f"<td class='mono'>{Escape(Finding.get('target', '')[:60])}</td>"
                     f"<td style='color:#8b949e'>{Escape(', '.join(Finding.get('correlated_rules', [])) or '-')}</td></tr>")
        More = (f'<p style="color:#8b949e;font-size:12px">Showing top 50 of {len(Findings)} '
                f'&mdash; full list via <span class="mono">--format json</span></p>' if len(Findings) > 50 else "")
        return (f"<h2>Vulnerability Summary ({len(Findings)} findings)</h2>"
                f"<table><tr>"
                f"<th>#</th><th>Severity</th><th>Score</th><th>Title</th><th>Asset</th><th>Rules</th>"
                f"</tr>{Rows}</table>{More}")

    def HtmlSurface(self, data: dict) -> str:
        Groups = SurfaceGroups(data)
        if not Groups:
            return ""
        Cards = ""
        for Label, Findings, Hosts, Action in Groups:
            Severity = Findings[0].get("severity", "info")
            HostList = Escape(", ".join(Hosts[:6])) + (f" (+{len(Hosts) - 6})" if len(Hosts) > 6 else "")
            Cards += (
                f'<div class="card card-{Escape(Severity)}">'
                f'<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">'
                f'{SeverityBadge(Severity)} <span class="score">{len(Findings)} hit(s) on {len(Hosts)} host(s)</span></div>'
                f'<div class="card-title">{Escape(Label)}</div>'
                f'<div class="card-target mono">{HostList}</div>'
                + (DetailRow("Do this next", Escape(Action)) if Action else "")
                + "</div>"
            )
        Intro = ('<p style="color:#8b949e;font-size:13px;margin:6px 0">'
                 'High-value endpoints worth poking first &mdash; full lists via '
                 '<span class="mono">webbuddy export</span>.</p>')
        return f"<h2>API &amp; Interesting Surface</h2>{Intro}{Cards}"

    def HtmlAssets(self, data: dict) -> str:
        Rows = "".join(f"<tr><td>{Escape(Label)}</td><td>{Count}</td></tr>"
                       for Label, Count in StatItems(data) if Count)
        if not Rows:
            return ""
        return ("<h2>Asset Inventory</h2>"
                '<p style="color:#8b949e;font-size:13px;margin:6px 0">'
                'Run <span class="mono">webbuddy export</span> on the workspace for the full lists.</p>'
                f"<table><tr><th>Data</th><th>Count</th></tr>{Rows}</table>")

    def HtmlMeta(self, data: dict) -> str:
        Modules = data.get("modules", {})
        if not Modules:
            return ""
        Rows = ""
        for Name, Run in Modules.items():
            Status = Run.get("status", "unknown")
            Color = "#3fb950" if Status == "completed" else ("#f85149" if Status == "failed" else "#8b949e")
            Rows += (f"<tr><td>{Escape(Name)}</td>"
                     f"<td style='color:{Color}'>{Escape(Status)}</td>"
                     f"<td>{Escape(ModuleSummary(Run.get('results') or {}))}</td></tr>")
        return ("<h2>Reconnaissance Metadata</h2>"
                "<table><tr><th>Module</th><th>Status</th><th>Results</th></tr>"
                f"{Rows}</table>")

    def HtmlDiff(self, data: dict) -> str:
        Diff = data.get("diff")
        if not Diff:
            return ""
        Parts = ["<h2>Changes Since Last Scan</h2>"]
        for Section, Changes in Diff.items():
            if not isinstance(Changes, dict):
                continue
            Added = Changes.get("added", [])
            Removed = Changes.get("removed", [])
            if not Added and not Removed:
                continue
            Parts.append(f"<h3>{Escape(Section)}</h3>")
            for Items, Class, Sign in ((Added, "diff-add", "+"), (Removed, "diff-rem", "-")):
                if Items:
                    Entries = "".join(f'<li class="{Class}">{Sign} {Escape(Item)}</li>' for Item in Items[:20])
                    Parts.append(f'<ul style="list-style:none;font-family:monospace;font-size:12px">{Entries}</ul>')
        return "".join(Parts)


def OpenQuestions(data: dict) -> list[str]:
    # Coverage gaps keyed on which module groups never ran
    Modules = data.get("modules") or {}
    Checks = [
        (("port-scan",), "Network ports were not scanned -- non-web services (DB/SSH/etc.) are untested."),
        (("cve-detection", "software-scan"), "No nuclei CVE/exposure scan ran -- known-vuln coverage is incomplete."),
        (("sql-injection", "xss-confirm", "lfi-check", "ssrf-check"), "No active injection testing ran -- inject with --request against real endpoints."),
        (("subdomains-passive", "crtsh-logs"), "No passive subdomain enumeration ran -- attack surface may be larger."),
        (("jwt-check", "oauth-check", "session-cookie-entropy"), "No auth/session testing ran -- token and session handling is untested."),
    ]
    return [Message for Names, Message in Checks if not any(Name in Modules for Name in Names)]


def StatItems(data: dict) -> list[tuple[str, int]]:
    Surface = (data.get("profile") or {}).get("surface_summary", {})
    LiveHosts = len(data["live_hosts"]) or Surface.get("live_hosts", 0)
    return [
        ("Subdomains",    len(data["subdomains"])),
        ("Live hosts",    LiveHosts),
        ("Endpoints",     len(data["endpoints"])),
        ("Parameters",    len(data["parameters"])),
        ("API endpoints", len(data["api_endpoints"])),
        ("Cloud assets",  len(data["cloud_buckets"])),
    ]


def SurfaceGroups(data: dict) -> list[tuple[str, list, list[str], str]]:
    # Interesting-endpoint findings grouped per label
    ByLabel: dict[str, list] = {}
    for Finding in data["findings"]:
        if Finding.get("title") in SURFACE_LABELS:
            ByLabel.setdefault(Finding["title"], []).append(Finding)
    Groups = []
    for Label in SURFACE_LABELS:
        Findings = ByLabel.get(Label)
        if not Findings:
            continue
        Hosts = sorted({UrlHost(Finding.get("target", "")) for Finding in Findings} - {""})
        Details = Findings[0].get("details", "")
        # Action follows "found - " in the details
        Action = Details.split("found - ", 1)[1].split(". Examples")[0] if "found - " in Details else ""
        Groups.append((Label, Findings, Hosts, Action))
    return Groups


def DeriveTargets(data: dict) -> list[dict]:
    # Fallback ranking when correlation produced no priority targets
    ByHost: dict[str, list] = {}
    for Finding in SevereFindings(data["findings"]):
        Target = Finding.get("target", "")
        if "://" not in Target:
            continue
        Host = UrlHost(Target).lower()
        if Host:
            ByHost.setdefault(Host, []).append(Finding)
    Targets = []
    for Host, Findings in ByHost.items():
        Findings.sort(key=lambda finding: finding.get("score", 0), reverse=True)
        Targets.append({
            "host":               Host,
            "score":              Findings[0].get("score", 0),
            "severity":           Findings[0].get("severity", "info"),
            "finding_count":      len(Findings),
            "why":                [Findings[0].get("title", "")],
            "recommended_action": "Review the findings on this host and confirm exploitability.",
            "in_attack_path":     False,
        })
    Targets.sort(key=lambda target: target["score"], reverse=True)
    for Rank, Target in enumerate(Targets, 1):
        Target["rank"] = Rank
    return Targets


def SevereFindings(findings: list) -> list:
    return [Finding for Finding in findings if Finding.get("severity") in ("critical", "high")]


def SurfaceSummary(data: dict) -> str:
    Parts = []
    if data["subdomains"]:
        Parts.append(f"{len(data['subdomains'])} subdomains")
    if data["endpoints"]:
        Parts.append(f"{len(data['endpoints'])} endpoints")
    if data["cloud_buckets"]:
        Parts.append(f"{len(data['cloud_buckets'])} cloud assets")
    return ", ".join(Parts) if Parts else "No data collected yet."


def SeverityCounts(findings: list) -> dict[str, int]:
    Counts: dict[str, int] = {}
    for Finding in findings:
        Severity = Finding.get("severity", "info")
        Counts[Severity] = Counts.get(Severity, 0) + 1
    return Counts


def OverallRisk(findings: list) -> str:
    if not findings:
        return "INFORMATIONAL"
    Worst = min(findings, key=lambda finding: SEVERITY_ORDER.get(finding.get("severity", "info"), 99))
    return Worst.get("severity", "info").upper()


def CountList(counts: dict | None, limit: int | None = None) -> str:
    # {"nginx": 3} -> "nginx (3)", most common first
    Ordered = sorted((counts or {}).items(), key=lambda item: -item[1])[:limit]
    return ", ".join(f"{Name} ({Count})" for Name, Count in Ordered)


def MarkdownCell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def Impact(finding: dict) -> str:
    Title = finding.get("title", "").lower()
    if "open cloud" in Title or "open bucket" in Title:
        return "Unauthenticated access to stored data; potential data breach or credential exposure from object listings."
    if "default" in Title and ("login" in Title or "cred" in Title or "password" in Title):
        return "Attacker authenticates as administrator using well-known default credentials."
    if "secret" in Title or "leak" in Title:
        return "Leaked credentials or API keys may grant unauthorized access to backend services or cloud infrastructure."
    if "takeover" in Title:
        return "Attacker can host malicious content under the target's trusted domain (phishing, credential harvesting)."
    if "sql" in Title:
        return "Database exfiltration, authentication bypass, or remote code execution via SQL injection."
    if "admin" in Title or "panel" in Title or "dashboard" in Title:
        return "Exposed management interface could allow unauthorized system access, data manipulation, or pivot point."
    if "dev" in Title or "staging" in Title:
        return "Development environment may contain debug endpoints, verbose errors, and relaxed auth controls."
    if "cve" in Title:
        return "Exploitation of a known vulnerability; impact depends on CVE specifics - consult the advisory."
    if "xss" in Title:
        return "Client-side script execution, session hijacking, or credential theft against application users."
    return "Potential unauthorized access or data exposure depending on exploitation context."


def Recommendation(finding: dict) -> str:
    Title = finding.get("title", "").lower()
    if "open cloud" in Title or "open bucket" in Title:
        return "Apply bucket policies to deny public access. Enable access logging. Audit stored contents for sensitive data."
    if "default" in Title and ("login" in Title or "cred" in Title or "password" in Title):
        return "Change default credentials immediately. Enforce MFA. Restrict admin panel to trusted IP ranges or VPN."
    if "secret" in Title or "leak" in Title:
        return "Rotate all exposed credentials immediately. Remove secrets from client-side bundles. Use a secrets manager."
    if "takeover" in Title:
        return "Remove dangling DNS CNAME records or re-claim the referenced resource to prevent hostile takeover."
    if "sql" in Title:
        return "Use parameterized queries. Audit ORM usage. Restrict DB user permissions. Enable WAF SQL injection rules."
    if "admin" in Title or "panel" in Title or "dashboard" in Title:
        return "Place admin interfaces behind VPN or IP allowlist. Enable strong authentication and audit logging."
    if "dev" in Title or "staging" in Title:
        return "Block public access to non-production environments. Place behind VPN authentication."
    if "cve" in Title:
        return "Apply vendor patches as per the CVE advisory. Confirm patched version is deployed via re-test."
    if "xss" in Title:
        return "Apply output encoding. Implement a strict Content Security Policy. Review all user-controlled input paths."
    return "Review the finding context and apply least-privilege controls. Retest after remediation."


def ImpactBusiness(finding: dict) -> str:
    Title = finding.get("title", "").lower()
    if "open cloud" in Title or "open bucket" in Title:
        return "Customer data may be publicly accessible without authentication."
    if "default" in Title and ("login" in Title or "cred" in Title or "password" in Title):
        return "An attacker could gain administrative control using publicly known passwords."
    if "secret" in Title or "leak" in Title:
        return "Internal credentials were exposed, risking unauthorized system access."
    if "takeover" in Title:
        return "Attackers could impersonate the organization on a trusted domain."
    if "sql" in Title:
        return "Database contents could be accessed or modified without authorization."
    if "admin" in Title or "jenkins" in Title or "grafana" in Title:
        return "Internal management tools are reachable from the internet."
    if "dev" in Title or "staging" in Title:
        return "Internal development infrastructure is unintentionally exposed publicly."
    return "A security weakness was identified that could be exploited to gain unauthorized access."


def UrlHost(url: str) -> str:
    if "://" in url:
        return urllib.parse.urlparse(url).hostname or ""
    return url.split("/", 1)[0].split(":", 1)[0]


def FindingReferences(finding: dict) -> list[str]:
    Cves = dict.fromkeys(Cve.upper() for Cve in re.findall(r"CVE-\d{4}-\d+", finding.get("title", ""), re.IGNORECASE))
    return [f"https://nvd.nist.gov/vuln/detail/{Cve}" for Cve in Cves]


def SarifLevel(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning"}.get((severity or "info").lower(), "note")


def SarifRuleId(finding: dict) -> str:
    # Producing module when known, else a title slug
    Modules = finding.get("source_modules") or []
    if Modules:
        return str(Modules[0])
    Slug = re.sub(r"[^a-z0-9]+", "-", finding.get("title", "finding").lower()).strip("-")
    return Slug[:60] or "finding"


def SarifRuleName(finding: dict) -> str:
    Modules = finding.get("source_modules") or []
    return str(Modules[0]) if Modules else finding.get("title", "finding")[:80]


def ModuleSummary(results: dict) -> str:
    Parts = []
    if results.get("asset_count"):
        Parts.append(f"{results['asset_count']} assets")
    if results.get("finding_count"):
        Parts.append(f"{results['finding_count']} findings")
    return ", ".join(Parts)
