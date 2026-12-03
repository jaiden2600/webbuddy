import ipaddress
import os
import urllib.parse

import yaml


class ScopeFilter:
    def __init__(self, path: str | None):
        self.path = path
        self.data: dict = {}
        if path and os.path.isfile(path):
            with open(path) as File:
                Loaded = yaml.safe_load(File)
            self.data = Loaded if isinstance(Loaded, dict) else {}

    # Out-of-scope wins; empty in-scope means everything
    def IsInScope(self, target: str) -> bool:
        if not self.data:
            return True
        Host = ExtractHost(target)
        if any(Matches(Host, str(Pattern)) for Pattern in self.data.get("out_of_scope") or []):
            return False
        InScope = self.data.get("in_scope") or []
        return not InScope or any(Matches(Host, str(Pattern)) for Pattern in InScope)


def ExtractHost(target: str) -> str:
    Target = target.strip()
    if "://" in Target:
        return (urllib.parse.urlparse(Target).hostname or Target).lower()
    Target = Target.split("/", 1)[0]
    if Target.startswith("["):
        return Target[1:].split("]", 1)[0].lower()
    # host:port, but leave bare IPv6 alone
    if Target.count(":") == 1:
        Target = Target.split(":", 1)[0]
    return Target.lower().rstrip(".")


def Matches(host: str, pattern: str) -> bool:
    Pattern = pattern.strip().lower()
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(Pattern, strict=False)
    except ValueError:
        pass

    # *.example.com covers the apex and any depth below it
    if Pattern.startswith("*."):
        Base = Pattern[2:]
        return host == Base or host.endswith("." + Base)
    return host == Pattern
