from webbuddy.sdk.types import ModuleSpec


def Module(description: str, name: str | None = None, category: str | None = None,
           severity: str = "info", tools: list | None = None, dependencies: list | None = None,
           phase: str | None = None, batch: bool = False, options: list | None = None):
    def Wrap(function):
        function.webbuddyspec = ModuleSpec(
            name=name,
            category=category,
            description=description,
            run=function,
            severity=severity,
            tools=tools,
            dependencies=dependencies,
            phase=phase,
            kind="python",
            batch=batch,
            options=options,
        )
        return function
    return Wrap
