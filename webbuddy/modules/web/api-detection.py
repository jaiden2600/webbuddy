import re
import urllib.parse

from webbuddy.sdk import Asset, Context, Module, wordlist

# (name, url) keyword wordlists folded into the matcher
WORDLISTS = [
    ("api-endpoints.txt",
     "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/api-endpoints.txt"),
    ("api-objects.txt",
     "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/objects.txt"),
]

API_REGEX = re.compile(
    r"(/api/|/v[0-9]+/|/rest/|/graphql|/oauth2?|/openid|/swagger|/api-docs|/openapi"
    r"|/swagger-ui|/docs|/soap|/json|/xml|/ajax|/saml|/sso|/auth|/login|/signin|/token"
    r"|/callback|/internal|/external|/admin|/console|/dashboard|/actuator|/health|/metrics"
    r"|/status|/debug|/rpc|/jsonrpc|/grpc|/wp-json|/wp-admin|/\.well-known|/config|/backup"
    r"|\.env|\.git|/phpinfo|/server-status|/secrets)",
    re.IGNORECASE,
)


@Module(batch=True,
        dependencies=["passive-url-extract", "web-spider"],
        description="Detects API and other interesting endpoints among discovered URLs (curated + wordlist union)")
def ApiDetect(targets: list[str], context: Context) -> list:
    Matchers = BuildMatchers(context)
    Assets = []
    Seen: set = set()
    for Url in context.Assets(kind="url"):
        if Url in Seen:
            continue
        Seen.add(Url)
        try:
            Parsed = urllib.parse.urlparse(Url if "://" in Url else "http://" + Url)
            Host = (Parsed.hostname or "").lower()
        except ValueError:
            continue
        # Path and query only; hostnames like test.example.com match tokens
        Resource = Parsed.path + (f"?{Parsed.query}" if Parsed.query else "")
        if any(Matcher(Resource) for Matcher in Matchers):
            Assets.append(Asset(Url, "api_endpoint", source=Host, module="api-detection"))
    return Assets


def BuildMatchers(context: Context) -> list:
    Matchers = [API_REGEX.search]
    for Name, Url in WORDLISTS:
        Wordlist = wordlist.Fetch(Url, Name)
        if not Wordlist:
            context.Log(f"api-detection: {Name} unavailable, skipping it")
            continue
        Regex = WordlistRegex(Wordlist)
        if Regex is not None:
            Matchers.append(Regex.search)
    return Matchers


def WordlistRegex(path: str) -> re.Pattern | None:
    # Short or numeric tokens match almost any URL
    Tokens = set()
    try:
        with open(path, errors="ignore") as File:
            for Line in File:
                Token = Line.strip().strip("/")
                if len(Token) < 2 or Token.startswith("#") or Token.isdigit():
                    continue
                Tokens.add(re.escape(Token))
    except OSError:
        return None
    if not Tokens:
        return None
    return re.compile(r"/(?:" + "|".join(sorted(Tokens)) + r")(?:[/?.#]|$)", re.IGNORECASE)
