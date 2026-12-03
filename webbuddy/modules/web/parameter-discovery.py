import urllib.parse

from webbuddy.sdk import Asset, Context, Module


@Module(batch=True,
        dependencies=["passive-url-extract", "web-spider"],
        description="Extracts every parameterised URL as a `parameter` asset for the injection/DAST modules")
def ParameterDiscovery(targets: list[str], context: Context) -> list:
    Assets, Seen = [], set()
    for Url in context.Assets(kind="url"):
        if "=" not in Url or Url in Seen:
            continue
        Seen.add(Url)
        try:
            Host = (urllib.parse.urlparse(Url).hostname or "").lower()
        except ValueError:
            continue
        Assets.append(Asset(Url, "parameter", source=Host, module="parameter-discovery"))
    return Assets
