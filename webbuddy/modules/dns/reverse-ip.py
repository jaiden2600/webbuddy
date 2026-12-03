import socket

from webbuddy.sdk import Context, Finding, Module


@Module(dependencies=["dns-resolve"],
        description="Performs reverse DNS (PTR) lookups on each resolved IP asset")
def ReverseIp(target: str, context: Context) -> list[Finding]:
    Findings = []
    for Ip in dict.fromkeys(context.Assets(kind="ip", source=target)):
        try:
            Ptr = socket.gethostbyaddr(Ip)[0]
        except (OSError, UnicodeError):
            continue
        Findings.append(Finding(f"Reverse DNS: {Ip} -> {Ptr}", target, severity="info",
                                module="reverse-ip", evidence=f"PTR record for {Ip} resolves to {Ptr}"))
    return Findings
