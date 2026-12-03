import random
import string
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, inject

MAX_POSITIONS = 40


@Module(dependencies=["parameter-discovery"],
        description="Injects Perl 'marker' x 3 string-repeat expressions into query/body/header positions, confirmed via evaluated output",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def PerlInjection(target, context):
    Positions = inject.PositionsFor(context, ParameterUrls(context, target))[:MAX_POSITIONS]
    if not Positions:
        return []

    Findings, Seen = [], set()
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 20)) as Pool:
        Futures = {Pool.submit(CheckPosition, Position, context.rate): Position for Position in Positions}
        for Future in as_completed(Futures):
            Position = Futures[Future]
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
                Findings.append(Finding(f"Perl Code Injection: {Position.label}", Url, severity="critical",
                                        module="perl-injection", evidence=Hit))
    return Findings


def CheckPosition(position, rate):
    Marker = "ps" + "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    Payload = f"'{Marker}' x 3"
    Response = position.Send(http, Payload, timeout=8, rate=rate)
    if Response.status and (Marker * 3) in Response.text and Payload not in Response.text:
        return f"Repeat expression {Payload!r} in {position.label} evaluated to {Marker * 3!r} in the response (raw payload not present)"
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
