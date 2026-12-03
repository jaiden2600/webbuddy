import random
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Finding, Module, Option, http, inject

MAX_POSITIONS = 40

# {A}/{B} become random two-digit numbers; (template, [candidate engines])
PAYLOADS = [
    ("{{{{{A}*{B}}}}}",                    ["Jinja2", "Twig", "Nunjucks", "Tornado", "Pebble", "Squirrelly", "Vue SSR", "Blade (raw)"]),
    ("${{{A}*{B}}}",                       ["FreeMarker", "Thymeleaf", "Mako", "JSP EL", "Spring SpEL", "Marko", "Velocity (bare)"]),
    ("#{{{A}*{B}}}",                       ["Pug/Jade", "Slim", "Spring SpEL (alt)"]),
    ("<%= {A}*{B} %>",                     ["ERB", "EJS", "Underscore/Lodash templates"]),
    ("@({A}*{B})",                         ["Razor (.NET)", "Play Twirl (Scala)"]),
    ("{{{A}*{B}}}",                        ["Smarty"]),
    ("[% {A}*{B} %]",                      ["Perl Template Toolkit"]),
    ("#{A}*{B}#",                          ["ColdFusion (CFML)"]),
    ("{{{{= {A}*{B} }}}}",                 ["doT.js"]),
    ("#set($x={A}*{B})${{x}}",             ["Velocity"]),
    ("[#assign x={A}*{B}]${{x}}",          ["FreeMarker (bracket syntax)"]),
    ("<#assign x={A}*{B}>${{x}}",          ["FreeMarker (angle syntax)"]),
    ('{{math equation="{A}*{B}"}}',        ["Smarty (math function, legacy)"]),
    ("{{% assign x = {A} | times: {B} %}}{{{{x}}}}", ["Liquid"]),
    ("{{!!{A}*{B}!!}}",                    ["Laravel Blade (raw echo)"]),
    ("<?={A}*{B}?>",                       ["PHP short-echo"]),
]


@Module(dependencies=["parameter-discovery"],
        description="Injects 25+ safe template math expressions into query/body/header positions to detect SSTI",
        options=[Option("target", "Test only this URL, bypassing discovered parameters"),
                Option("file", "File of URLs to test, one per line")])
def SstiCheck(target, context):
    Positions = inject.PositionsFor(context, ParameterUrls(context, target))[:MAX_POSITIONS]
    Tasks = [(Position, Template, Engines) for Position in Positions for Template, Engines in PAYLOADS]
    if not Tasks:
        return []

    Findings, Seen = [], set()
    with ThreadPoolExecutor(max_workers=min(context.concurrency, 30)) as Pool:
        Futures = {Pool.submit(Probe, Position, Template, context.rate): (Position, Engines)
                  for Position, Template, Engines in Tasks}
        for Future in as_completed(Futures):
            Position, Engines = Futures[Future]
            Method, Url = Position.Base()
            Key = (Url.split("?")[0], Position.label)
            if Key in Seen:
                continue
            try:
                Hit = Future.result()
            except Exception:
                continue
            if Hit:
                Payload, Product = Hit
                Seen.add(Key)
                Findings.append(Finding(
                    f"Server-Side Template Injection: {Position.label}", Url, severity="critical",
                    module="sst-injection",
                    evidence=f"Payload {Payload} evaluated to {Product}. "
                             f"Candidate engine(s): {', '.join(Engines)}"))
    return Findings


def Probe(position, template, rate):
    Multiplicand, Multiplier = random.randint(12, 97), random.randint(12, 97)
    Product = Multiplicand * Multiplier
    Payload = template.format(A=Multiplicand, B=Multiplier)

    Response = position.Send(http, Payload, timeout=8, rate=rate)
    if not Response.status:
        return None
    # Evaluated, not just reflected
    if str(Product) in Response.text and Payload not in Response.text:
        return (Payload, Product)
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
