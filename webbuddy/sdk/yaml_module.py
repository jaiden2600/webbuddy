# Compiles a YAML module (run.shell or run.http) into a ModuleSpec

import json
import os
import re
import shlex
import subprocess
import tempfile
import urllib.parse

import yaml

import webbuddy.core.helpers as helpers
from webbuddy.sdk import http
from webbuddy.sdk.types import Asset, Finding, ModuleSpec

MISSING = object()


def LoadYamlModule(path: str, category: str | None = None, name: str | None = None) -> ModuleSpec:
    with open(path) as File:
        Data = yaml.safe_load(File) or {}

    Name = Data.get("name", name)
    Category = Data.get("category", category)
    Description = Data.get("description", "")
    Severity = Data.get("severity", "info")
    Run = Data.get("run", {}) or {}
    FindingRules = Data.get("findings", []) or []
    AssetRule = Data.get("assets")
    Timeout = Data.get("timeout", 30)
    Tools = Data.get("tools", []) or []
    IsBatch = bool(Data.get("batch", False))

    def RunFunction(target, context):
        Targets = target if isinstance(target, list) else [target]
        if "http" in Run:
            Items = []
            for Each in Targets:
                Items += RunHttp(Run["http"], Each, context.rate)
        elif "shell" in Run:
            Items = RunShell(Run["shell"], Run, target, context, Timeout, Name)
        else:
            Items = []

        Results = []
        for Item in Items:
            Results += EvalFindings(FindingRules, Item, Name, Severity)
        if AssetRule:
            Results += EvalAssets(AssetRule, Items, Name)
        return Results

    return ModuleSpec(name=Name, category=Category, description=Description, run=RunFunction,
                      severity=Severity, tools=Tools, kind="yaml", batch=IsBatch)


# Placeholders (shell-quoted on substitution, don't quote them in YAML):
#   {target} {targets_file} {input_file} {output_file} {payload}
def RunShell(template: str, run: dict, target, context, timeout: int, name: str) -> list[dict]:
    IsBatch = isinstance(target, list)
    Targets = target if IsBatch else [target]
    Label = (Targets[0] if Targets else "") if IsBatch else target
    Payloads = run.get("payloads") or [None]
    Prefix = name or "yaml"

    Substitutions = {}
    if "{targets_file}" in template:
        Substitutions["{targets_file}"] = WriteScratch(context, Targets, f"{Prefix}_targets")
    if "{input_file}" in template:
        Kind = run.get("input_kind")
        Values = context.Assets(kind=Kind) if IsBatch else (
            context.Assets(kind=Kind, source=target) or context.Assets(kind=Kind))
        Substitutions["{input_file}"] = WriteScratch(context, Values, f"{Prefix}_input")
    if not IsBatch:
        Substitutions["{target}"] = str(target)

    Items = []
    for Payload in Payloads:
        Command = template
        OutputPath = None
        if "{output_file}" in Command:
            OutputPath = WriteScratch(context, [], f"{Prefix}_out")
            Command = Command.replace("{output_file}", shlex.quote(OutputPath))
        for Key, Value in Substitutions.items():
            Command = Command.replace(Key, shlex.quote(Value))
        if Payload is not None:
            Command = Command.replace("{payload}", shlex.quote(str(Payload)))

        StdoutPath = WriteScratch(context, [], f"{Prefix}_stdout")
        ReturnCode = None
        with open(StdoutPath, "w") as Stdout:
            try:
                Process = helpers.RunTool(Command, Stdout, name=Prefix, timeout=timeout,
                                          shell=True, stderr=subprocess.STDOUT)
                ReturnCode = Process.returncode if Process else None
            except TimeoutError:
                helpers.Warn(f"{Prefix} timed out after {timeout}s, using partial output")
        ReadPath = OutputPath if OutputPath and os.path.getsize(OutputPath) else StdoutPath
        with open(ReadPath, errors="ignore") as File:
            Text = File.read()
        Items.append({"text": Text, "status": ReturnCode, "headers": {}, "payload": Payload,
                      "param": None, "target": Label})
    return Items


# Unique scratch file so concurrent targets don't collide
def WriteScratch(context, values, prefix: str) -> str:
    os.makedirs(context.bin, exist_ok=True)
    Handle, Path = tempfile.mkstemp(prefix=f"{prefix}_", suffix=".txt", dir=context.bin)
    with os.fdopen(Handle, "w") as File:
        for Value in values:
            File.write(str(Value) + "\n")
    return Path


def RunHttp(spec: dict, target: str, rate: float) -> list[dict]:
    Method = str(spec.get("method", "GET")).upper()
    Headers = spec.get("headers") or {}
    Path = spec.get("path")
    Payloads = spec.get("payloads") or [None]
    Base = target if "://" in target else f"https://{target}"
    Items = []

    if spec.get("param_fuzz"):
        Parsed = urllib.parse.urlparse(Base)
        Parameters = urllib.parse.parse_qs(Parsed.query)
        for Parameter in Parameters:
            for Payload in Payloads:
                Mutated = {Key: Values[:] for Key, Values in Parameters.items()}
                Mutated[Parameter] = [str(Payload)]
                NewUrl = urllib.parse.urlunparse(Parsed._replace(query=urllib.parse.urlencode(Mutated, doseq=True)))
                Items.append(HttpItem(Method, NewUrl, Headers, rate, Payload, Parameter, target))
        return Items

    # Without a path the payload has nowhere to go, so send once
    if not Path:
        Payloads = [None]
    for Payload in Payloads:
        Url = Base
        if Path:
            Url = urllib.parse.urljoin(Base, str(Path).replace("{payload}", str(Payload or "")))
        Items.append(HttpItem(Method, Url, Headers, rate, Payload, None, target))
    return Items


def HttpItem(method: str, url: str, headers: dict, rate: float, payload, parameter, target: str) -> dict:
    Headers = {Key: str(Value).replace("{payload}", str(payload or "")) for Key, Value in headers.items()}
    Response = http.Request(method, url, headers=Headers, rate=rate)
    return {"text": Response.text, "status": Response.status, "headers": Response.headers,
            "payload": payload, "param": parameter, "target": target}


def MatchWhen(when: dict, item: dict) -> bool:
    Text = item.get("text", "")
    for Key, Expected in when.items():
        if Key in ("contains", "body_contains"):
            if str(Expected) not in Text:
                return False
        elif Key == "not_contains":
            if str(Expected) in Text:
                return False
        elif Key == "regex":
            if not re.search(Expected, Text):
                return False
        elif Key == "status":
            Wanted = Expected if isinstance(Expected, list) else [Expected]
            if item.get("status") not in Wanted:
                return False
        elif Key == "header":
            if not HeaderMatch(item.get("headers") or {}, Expected):
                return False
        elif Key == "json":
            if not JsonMatch(Text, Expected):
                return False
    return True


def HeaderMatch(headers: dict, spec: dict) -> bool:
    for WantedName, WantedPattern in spec.items():
        IsHit = any(Name.lower() == WantedName.lower() and re.search(WantedPattern, str(Value))
                    for Name, Value in headers.items())
        if not IsHit:
            return False
    return True


def JsonMatch(text: str, spec) -> bool:
    try:
        Data = json.loads(text)
    except Exception:
        return False
    if isinstance(spec, dict):
        return all(JsonGet(Data, Path) == Expected for Path, Expected in spec.items())
    return JsonGet(Data, spec) is not MISSING


def JsonGet(data, path):
    Current = data
    for Part in str(path).split("."):
        if isinstance(Current, dict) and Part in Current:
            Current = Current[Part]
        elif isinstance(Current, list) and Part.isdigit() and int(Part) < len(Current):
            Current = Current[int(Part)]
        else:
            return MISSING
    return Current


def Interpolate(text: str, item: dict) -> str:
    if not text:
        return text
    return (text.replace("{target}", str(item.get("target") or ""))
                .replace("{payload}", str(item.get("payload") or ""))
                .replace("{param}", str(item.get("param") or ""))
                .replace("{status}", str(item.get("status") or "")))


def EvalFindings(rules: list, item: dict, name: str, severity: str) -> list[Finding]:
    Findings = []
    for Rule in rules:
        if MatchWhen(Rule.get("when", {}) or {}, item):
            Findings.append(Finding(
                Interpolate(Rule.get("title", "match"), item),
                item.get("target") or "",
                severity=Rule.get("severity", severity),
                evidence=Interpolate(Rule.get("evidence", ""), item),
                module=name,
            ))
    return Findings


def EvalAssets(rule: dict, items: list[dict], name: str) -> list[Asset]:
    Kind = rule.get("kind", "host")
    Pattern = re.compile(rule["match"]) if rule.get("match") else None
    if rule.get("from", "lines") != "lines":
        return []
    Seen = set()
    Assets = []
    for Item in items:
        for Line in Item.get("text", "").splitlines():
            Value = Line.strip()
            if not Value or Value in Seen or (Pattern and not Pattern.search(Value)):
                continue
            Seen.add(Value)
            Assets.append(Asset(Value, kind=Kind, source=Item.get("target"), module=name))
    return Assets
