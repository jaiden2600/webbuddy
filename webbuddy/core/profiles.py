import os

import yaml

BUILTIN_DIRECTORY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config", "profiles")
USER_DIRECTORY = os.path.join(os.path.expanduser("~"), ".webbuddy", "profiles")


# User profiles override built-ins of the same name
def ProfilePaths() -> dict[str, str]:
    Paths: dict[str, str] = {}
    for Directory in (BUILTIN_DIRECTORY, USER_DIRECTORY):
        if not os.path.isdir(Directory):
            continue
        for Entry in sorted(os.listdir(Directory)):
            if Entry.endswith((".yaml", ".yml")):
                Paths[os.path.splitext(Entry)[0]] = os.path.join(Directory, Entry)
    return Paths


def ReadProfile(path: str) -> dict:
    with open(path) as File:
        Data = yaml.safe_load(File)
    if not isinstance(Data, dict):
        raise ValueError(f"{path} is not a YAML mapping")
    return Data


def LoadProfile(name: str) -> list[str]:
    Name = name.removesuffix(".yaml").removesuffix(".yml")
    Paths = ProfilePaths()
    if Name not in Paths:
        raise ValueError(f"Unknown profile '{name}'. Available: {', '.join(sorted(Paths))}")
    return [str(Module) for Module in (ReadProfile(Paths[Name]).get("modules") or [])]


def ListProfiles() -> list[dict]:
    Profiles = []
    for Name, Path in sorted(ProfilePaths().items()):
        try:
            Data = ReadProfile(Path)
        except (OSError, ValueError, yaml.YAMLError):
            continue
        Profiles.append({
            "name":        Name,
            "description": Data.get("description", ""),
            "modules":     [str(Module) for Module in (Data.get("modules") or [])],
        })
    return Profiles
