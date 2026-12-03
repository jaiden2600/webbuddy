from webbuddy.sdk import Context, Finding, Module

DORK_TEMPLATES = [
    'site:{domain} ext:php',
    'site:{domain} ext:log | ext:txt | ext:conf | ext:cnf | ext:ini | ext:env | ext:sh | ext:bak | ext:backup | ext:swp | ext:old | ext:~ | ext:git | ext:svn | ext:htpasswd | ext:htaccess | ext:json',
    'site:{domain} intitle:"index of"',
    'site:{domain} inurl:api|swagger|v1|v2|openapi|documentation|docs|developer|graphql|internal|backend|wsdl|owa|swaging|prod|dev',
    'site:{domain} inurl:test | inurl:env | inurl:dev | inurl:staging | inurl:sandbox | inurl:debug | inurl:temp | inurl:internal | inurl:demo',
    'site:groups.google.com {domain}',
    'site:{domain} intext:"choose file" | intext:"select file" | intext:"upload PDF"',
]


@Module(description="Generates Google dork queries for the target domain (no scraping -- output only)")
def GoogleDorks(target: str, context: Context) -> list[Finding]:
    Domain = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    if not Domain:
        return []
    Dorks = [Template.format(domain=Domain) for Template in DORK_TEMPLATES]
    return [Finding("Google dork queries generated", Domain, severity="info", module="google-dorks",
                    evidence="\n".join(Dorks))]
