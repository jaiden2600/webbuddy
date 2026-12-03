import json
import urllib.request

import webbuddy.core.helpers as helpers
from webbuddy.sdk.types import SEVERITIES, SEVERITY_RANK

MAX_LISTED = 8
DISCORD_LIMIT = 1900


def Config() -> dict:
    return (helpers.LoadUserConfig() or {}).get("notify") or {}


def NotifyScanComplete(database, label: str, workspace: str) -> None:
    Settings = Config()
    Webhook = Settings.get("webhook")
    if not Webhook:
        helpers.Warn("--notify set but no notify.webhook in ~/.webbuddy/config.yaml, skipping")
        return

    Threshold = SEVERITY_RANK.get(str(Settings.get("min_severity", "high")).lower(), 1)
    Findings = database.AllFindings()
    Notable = [Finding for Finding in Findings
               if SEVERITY_RANK.get(Finding.get("severity") or "info", 9) <= Threshold]

    try:
        Post(Webhook, BuildMessage(label, workspace, Findings, Notable, Threshold))
        helpers.Ok(f"Notification sent -> {Redact(Webhook)}")
    except Exception as Problem:
        helpers.Warn(f"Notification failed ({Redact(Webhook)}): {Problem}")


def NotifyWatchDiff(workspace: str, findings: list[str], hosts: list[str]) -> None:
    Webhook = Config().get("webhook")
    if not Webhook:
        helpers.Warn("--notify set but no notify.webhook in ~/.webbuddy/config.yaml, skipping")
        return
    Lines = ["*Web Buddy* watch - new since last cycle",
             f"{len(findings)} new finding(s), {len(hosts)} new host(s)"]
    if findings:
        Lines.append("\nNew findings:")
        Lines += [f"  • {Line}" for Line in findings[:10]]
    if hosts:
        Lines.append("\nNew hosts:")
        Lines += [f"  • {Host}" for Host in hosts[:10]]
    Lines.append(f"\nWorkspace: {workspace}")
    try:
        Post(Webhook, "\n".join(Lines))
        helpers.Ok(f"Notification sent -> {Redact(Webhook)}")
    except Exception as Problem:
        helpers.Warn(f"Notification failed ({Redact(Webhook)}): {Problem}")


def BuildMessage(label: str, workspace: str, findings: list[dict], notable: list[dict],
                 threshold: int) -> str:
    Counts = {Severity: sum(1 for Finding in findings if Finding.get("severity") == Severity)
              for Severity in SEVERITIES}
    Leading = [f"{Counts[Severity]} {Severity}" for Severity in ("critical", "high", "medium") if Counts[Severity]]
    Lines = [f"*Web Buddy* scan complete: `{label}`",
             f"{len(findings)} finding(s)" + (f" ({', '.join(Leading)})" if Leading else "")]
    if notable:
        Kind = "critical/high" if threshold <= 1 else "notable"
        Lines.append(f"\nTop {min(len(notable), MAX_LISTED)} {Kind} finding(s):")
        for Finding in SortBySeverity(notable)[:MAX_LISTED]:
            Severity = (Finding.get("severity") or "info").upper()
            Lines.append(f"  • [{Severity}] {Finding.get('title', '')} - {Finding.get('target', '')}")
    else:
        Lines.append("No findings at or above the notify threshold.")
    Lines.append(f"\nWorkspace: {workspace}")
    return "\n".join(Lines)


def SortBySeverity(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda finding: SEVERITY_RANK.get(finding.get("severity") or "info", 9))


def Post(url: str, text: str) -> None:
    Prepared = urllib.request.Request(
        url, data=json.dumps(BuildPayload(url, text)).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "webbuddy"})
    with urllib.request.urlopen(Prepared, timeout=15):
        pass


# Slack reads text, Discord reads content; generic gets both
def BuildPayload(url: str, text: str) -> dict:
    Lowered = url.lower()
    if "hooks.slack.com" in Lowered:
        return {"text": text}
    if "discord.com/api/webhooks" in Lowered or "discordapp.com/api/webhooks" in Lowered:
        return {"content": text[:DISCORD_LIMIT]}
    return {"text": text, "content": text}


def Redact(url: str) -> str:
    Parts = url.split("/")
    return "/".join(Parts[:3]) + "/…" if len(Parts) > 3 else url
