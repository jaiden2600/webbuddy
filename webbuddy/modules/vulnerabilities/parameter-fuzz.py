from webbuddy.sdk import Module, nuclei
from webbuddy.sdk.types import Context


@Module(batch=True, dependencies=["parameter-discovery"], tools=["nuclei"],
        description="Fuzzes discovered parameters for injection flaws with Nuclei DAST")
def ParameterFuzz(targets: list[str], context: Context) -> list:
    return nuclei.Run(context, context.Assets(kind="parameter"), "parameter-fuzz", arguments=["-dast"])
