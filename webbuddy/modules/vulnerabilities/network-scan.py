from webbuddy.sdk import Module, nuclei


@Module(batch=True, dependencies=["port-scan"], tools=["nuclei"],
        description="Runs nuclei's network-protocol templates against discovered open ports (Redis/MySQL/SMB/FTP/...)")
def NetworkScan(targets, context):
    # Fall back to the service assets' host:port when no port assets exist
    Ports = context.Assets(kind="port")
    if not Ports:
        Ports = [Service.split("\t", 1)[0] for Service in context.Assets(kind="service") if Service]
    if not Ports:
        return []

    return nuclei.Run(context, sorted(set(Ports)), "network-scan", templates=["network/"])
