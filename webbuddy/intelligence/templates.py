import os

import yaml

BUILTIN_DIRECTORY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config", "report_templates")
USER_DIRECTORY = os.path.expanduser("~/.webbuddy/report_templates")

SECTION_MAP = {
    "executive_summary":      "executive",
    "priority_targets":       "targets",
    "api_surface":            "surface",
    "target_profile":         "profile",
    "critical_high_findings": "critical",
    "attack_paths":           "paths",
    "vulnerability_summary":  "vulns",
    "asset_inventory":        "assets",
    "recon_metadata":         "meta",
    "changes_since_last":     "diff",
}


def ReadTemplate(path: str) -> dict:
    with open(path, encoding="utf-8") as File:
        Template = yaml.safe_load(File)
    if not isinstance(Template, dict):
        raise ValueError(f"Template '{path}' is not a YAML mapping")
    return Template


def LoadTemplate(name: str) -> dict:
    Name = name.removesuffix(".yaml")
    for Directory in (USER_DIRECTORY, BUILTIN_DIRECTORY):
        Path = os.path.join(Directory, f"{Name}.yaml")
        if os.path.isfile(Path):
            return ReadTemplate(Path)
    Available = ", ".join(Template["name"] for Template in ListTemplates()) or "(none)"
    raise ValueError(f"Template '{name}' not found. Available: {Available}")


def ListTemplates() -> list[dict]:
    Seen:   set[str] = set()
    Result: list[dict] = []
    for Directory in (USER_DIRECTORY, BUILTIN_DIRECTORY):
        if not os.path.isdir(Directory):
            continue
        for FileName in sorted(os.listdir(Directory)):
            Name = FileName.removesuffix(".yaml")
            if Name == FileName or Name in Seen:
                continue
            Seen.add(Name)
            try:
                Template = ReadTemplate(os.path.join(Directory, FileName))
            except (OSError, ValueError, yaml.YAMLError):
                continue
            Result.append({
                "name":        Template.get("name", Name),
                "description": Template.get("description", ""),
                "format":      Template.get("format", "html"),
                "source":      "user" if Directory == USER_DIRECTORY else "built-in",
            })
    return Result
