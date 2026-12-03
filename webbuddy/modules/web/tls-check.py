import socket
import ssl
from datetime import datetime, timezone

from webbuddy.sdk import Context, Finding, Module

TIMEOUT = 10
EXPIRY_WARN_DAYS = 21


@Module(dependencies=["http-probe"],
        description="Inspects TLS certs (expiry, self-signed, hostname mismatch) and deprecated protocol support")
def TlsCheck(target: str, context: Context) -> list:
    Host, Port = HostPort(target)
    if not Host:
        return []
    return CertificateFindings(Host, Port) + ProtocolFindings(Host, Port)


def HostPort(target: str) -> tuple[str, int]:
    Netloc = target.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
    if Netloc.startswith("["):
        Host, Separator, Rest = Netloc[1:].partition("]")
        Port = Rest.lstrip(":")
        return Host, int(Port) if Port.isdigit() else 443
    if Netloc.count(":") == 1:
        Host, Separator, Port = Netloc.partition(":")
        return Host, int(Port) if Port.isdigit() else 443
    return Netloc, 443


def CertificateFindings(host: str, port: int) -> list:
    TlsContext = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as Connection:
            with TlsContext.wrap_socket(Connection, server_hostname=host) as Tls:
                return ExpiryFindings(host, Tls.getpeercert())
    except ssl.SSLCertVerificationError as Error:
        return [VerificationFinding(host, str(Error))]
    except (ssl.SSLError, OSError):
        return []


def VerificationFinding(host: str, message: str) -> Finding:
    Lowered = message.lower()
    if "expired" in Lowered:
        return Finding("TLS certificate expired", host, severity="high", module="tls-check", evidence=message)
    if "self-signed" in Lowered or "self signed" in Lowered:
        return Finding("TLS certificate is self-signed", host, severity="medium", module="tls-check", evidence=message)
    if "hostname mismatch" in Lowered or "doesn't match" in Lowered or "no match" in Lowered:
        return Finding("TLS certificate hostname mismatch", host, severity="medium", module="tls-check", evidence=message)
    return Finding("TLS certificate failed validation", host, severity="medium", module="tls-check", evidence=message)


def ExpiryFindings(host: str, certificate: dict | None) -> list:
    NotAfter = (certificate or {}).get("notAfter")
    if not NotAfter:
        return []
    try:
        Expires = datetime.strptime(NotAfter, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return []
    DaysLeft = (Expires - datetime.now(timezone.utc)).days
    if DaysLeft < 0:
        return [Finding("TLS certificate expired", host, severity="high", module="tls-check",
                        evidence=f"Expired {-DaysLeft} day(s) ago ({NotAfter})")]
    if DaysLeft <= EXPIRY_WARN_DAYS:
        return [Finding("TLS certificate expiring soon", host, severity="low", module="tls-check",
                        evidence=f"Expires in {DaysLeft} day(s) ({NotAfter})")]
    return []


def ProtocolFindings(host: str, port: int) -> list:
    Findings = []
    for Label, Version, Severity in (("TLS 1.0", ssl.TLSVersion.TLSv1, "medium"),
                                     ("TLS 1.1", ssl.TLSVersion.TLSv1_1, "low")):
        if IsProtocolAccepted(host, port, Version):
            Findings.append(Finding(f"Deprecated {Label} accepted", host, severity=Severity,
                                    module="tls-check",
                                    evidence=f"Server completed a {Label} handshake; this protocol is deprecated"))
    return Findings


def IsProtocolAccepted(host: str, port: int, version: ssl.TLSVersion) -> bool:
    TlsContext = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    TlsContext.check_hostname = False
    TlsContext.verify_mode = ssl.CERT_NONE
    try:
        # Default security level refuses legacy protocols client-side
        TlsContext.set_ciphers("DEFAULT:@SECLEVEL=0")
        TlsContext.minimum_version = version
        TlsContext.maximum_version = version
    except (ssl.SSLError, ValueError, OSError):
        return False
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as Connection:
            with TlsContext.wrap_socket(Connection, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False
