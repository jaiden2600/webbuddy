import random
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, inject

MAX_POSITIONS = 40


@Module(dependencies=["parameter-discovery"],
        description="Injects bare and <?php tag-wrapped A*B arithmetic into query/body/header positions, confirmed via computed-result evaluation",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def PhpCodeInjection(target, context):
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
                Findings.append(Finding(f"PHP Code Injection: {Position.label}", Url, severity="critical",
                                        module="php-code-injection", evidence=Hit))
    return Findings


def CheckPosition(position, rate):
    Multiplicand, Multiplier = random.randint(11, 97), random.randint(11, 97)
    Product = Multiplicand * Multiplier

    for Payload, Label in ((f"{Multiplicand}*{Multiplier}", "bare eval() arithmetic"),
                            (f"<?php echo {Multiplicand}*{Multiplier}; ?>", "raw <?php ?> tag")):
        Response = position.Send(http, Payload, timeout=8, rate=rate)
        if Response.status and str(Product) in Response.text and Payload not in Response.text:
            return f"{Label} {Payload!r} in {position.label} evaluated to {Product} in the response (raw payload not present)"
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
