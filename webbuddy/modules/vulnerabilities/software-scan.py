from webbuddy.sdk import Module, nuclei

TAGS = ("info,config,default-logins,misconfiguration,"
         "exposed-panels,panel,takeover,exposure,tech")


@Module(batch=True, dependencies=["http-probe"], tools=["nuclei"],
        description="Scans live hosts for exposures, default logins, panels and misconfigs")
def SoftwareScan(targets, context):
    Hosts = context.Assets(kind="live_host") or context.Assets(kind="resolved") or list(targets)
    return nuclei.Run(context, Hosts, "software-scan", tags=TAGS)
