# Loads modules/<category>/<name>.py|.yaml, then ~/.webbuddy/modules overrides

import importlib.util
import os

from webbuddy.core.helpers import Info, Warn
from webbuddy.sdk.types import ModuleSpec

REGISTRY: dict[str, ModuleSpec] = {}
ORIGINS: dict[str, str] = {}
DISCOVERED = False

BUILTIN_DIRECTORY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "modules")
USER_DIRECTORY = os.path.join(os.path.expanduser("~"), ".webbuddy", "modules")
SKIP_DIRECTORIES = {"__pycache__"}


def AddSpec(spec: ModuleSpec, stem: str, folder: str, origin: str) -> None:
    if spec.name is None:
        spec.name = stem
    if spec.category is None:
        spec.category = folder
    REGISTRY[spec.name] = spec
    ORIGINS[spec.name] = origin


def LoadPythonFile(path: str, folder: str, origin: str) -> None:
    Stem = os.path.splitext(os.path.basename(path))[0]
    ModuleName = f"webbuddy_module_{origin}_{folder}_{Stem}".replace("-", "_")
    Spec = importlib.util.spec_from_file_location(ModuleName, path)
    Loaded = importlib.util.module_from_spec(Spec)
    Spec.loader.exec_module(Loaded)
    for Attribute in vars(Loaded).values():
        Found = getattr(Attribute, "webbuddyspec", None)
        if isinstance(Found, ModuleSpec):
            AddSpec(Found, Stem, folder, origin)


def LoadYamlFile(path: str, folder: str, origin: str) -> None:
    from webbuddy.sdk.yaml_module import LoadYamlModule
    Stem = os.path.splitext(os.path.basename(path))[0]
    AddSpec(LoadYamlModule(path, category=folder, name=Stem), Stem, folder, origin)


def DiscoverDirectory(base: str, origin: str) -> None:
    if not os.path.isdir(base):
        return
    for Folder in sorted(os.listdir(base)):
        CategoryDirectory = os.path.join(base, Folder)
        if not os.path.isdir(CategoryDirectory) or Folder.startswith("_") or Folder in SKIP_DIRECTORIES:
            continue
        for Entry in sorted(os.listdir(CategoryDirectory)):
            if Entry.startswith("_"):
                continue
            Path = os.path.join(CategoryDirectory, Entry)
            try:
                if Entry.endswith(".py"):
                    LoadPythonFile(Path, Folder, origin)
                elif Entry.endswith((".yaml", ".yml")):
                    LoadYamlFile(Path, Folder, origin)
            except Exception as Error:
                Warn(f"Failed to load {Path}: {Error}")


def Discover() -> None:
    global DISCOVERED
    if DISCOVERED:
        return
    DISCOVERED = True
    DiscoverDirectory(BUILTIN_DIRECTORY, "builtin")
    DiscoverDirectory(USER_DIRECTORY, "user")

    BuiltinCount = sum(1 for Origin in ORIGINS.values() if Origin == "builtin")
    UserCount = sum(1 for Origin in ORIGINS.values() if Origin == "user")
    Info(f"Loaded {BuiltinCount} built-in module(s) -> {BUILTIN_DIRECTORY}")
    if os.path.isdir(USER_DIRECTORY):
        Info(f"Loaded {UserCount} user override module(s) -> {USER_DIRECTORY}")


def GetModule(name: str) -> ModuleSpec:
    Discover()
    return REGISTRY[name]


def ListModules() -> list[ModuleSpec]:
    Discover()
    return list(REGISTRY.values())


def ModulesByCategory() -> dict[str, list[ModuleSpec]]:
    Discover()
    Grouped: dict[str, list[ModuleSpec]] = {}
    for Spec in REGISTRY.values():
        Grouped.setdefault(Spec.category or "", []).append(Spec)
    for Category in Grouped:
        Grouped[Category].sort(key=lambda spec: spec.name)
    return {Category: Grouped[Category] for Category in sorted(Grouped)}


def ModuleOrigins() -> dict[str, str]:
    Discover()
    return dict(ORIGINS)


# Topological sort on dependencies, limited to the requested modules
def ResolveOrder(names: list[str]) -> list[ModuleSpec]:
    Discover()
    Requested: set[str] = set(names)
    Visited: set[str] = set()
    InStack: set[str] = set()
    Sorted: list[ModuleSpec] = []

    def Visit(name: str) -> None:
        if name in Visited or name in InStack:
            return
        Spec = REGISTRY.get(name)
        if Spec is None:
            return
        InStack.add(name)
        for Dependency in Spec.dependencies:
            if Dependency in Requested:
                Visit(Dependency)
        InStack.discard(name)
        Visited.add(name)
        Sorted.append(Spec)

    for Name in names:
        Visit(Name)
    return Sorted
