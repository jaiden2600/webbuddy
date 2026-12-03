from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, inject

MAX_POSITIONS = 40

PAYLOADS = ["*", "*)", "*))", "*(", "*(|(cn=*", "admin*)", "*)(|(objectclass=*)", "(cn=*)"]

ERROR_SIGNATURES = ("invalid dn syntax", "invalid filter", "bind failed",
                    "directory service", "openldap", "ldap exception", "naming exception",
                    "javax.naming", "system.directoryservices")


@Module(dependencies=["parameter-discovery"],
        description="Tests query/body/header positions for LDAP injection via filter-metacharacter payloads",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def LdapCheck(target, context):
    Positions = inject.PositionsFor(context, ParameterUrls(context, target))[:MAX_POSITIONS]
    if not Positions:
        return []

    Findings, Seen = [], set()
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 30)) as Pool:
        Futures = {}
        for Position in Positions:
            for Payload in PAYLOADS:
                Futures[Pool.submit(Probe, Position, Payload, context.rate)] = (Position, Payload)
        for Future in as_completed(Futures):
            Position, Payload = Futures[Future]
            Method, Url = Position.Base()
            Key = (Url.split("?")[0], Position.label)
            if Key in Seen:
                continue
            try:
                Hit = Future.result()
            except Exception:
                continue
            if Hit:
                Seen.add(Key)
                Findings.append(Finding(f"LDAP Injection: {Position.label}", Url, severity="high",
                                        module="ldap-injection",
                                        evidence=f"Payload {Payload!r} triggered LDAP error signature: {Hit}"))
    return Findings


def Probe(position, payload, rate):
    Response = position.Send(http, position.value + payload, timeout=8, rate=rate)
    if not Response.status:
        return None
    Lower = Response.text.lower()
    for Signature in ERROR_SIGNATURES:
        if Signature in Lower:
            return Signature
    return None


def ParameterUrls(context, host):
    Seen, Out = set(), []
    Urls = context.Assets(kind="parameter", source=host) \
        + [Link for Link in context.Assets(kind="url", source=host) if "?" in Link]
    if "?" in host:
        Urls.append(host)
    for Link in Urls:
        if Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out
