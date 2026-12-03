import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from webbuddy.sdk import Asset, Context, Module, http

# LinkFinder endpoint regex
REGEX = re.compile(r"""

  (?:"|')                               # Start newline delimiter

  (
    ((?:[a-zA-Z]{1,10}://|//)           # Match a scheme [a-Z]*1-10 or //
    [^"'/]{1,}\.                        # Match a domainname (any character + dot)
    [a-zA-Z]{2,}[^"']{0,})              # The domainextension and/or path

    |

    ((?:/|\.\./|\./)                    # Start with /,../,./
    [^"'><,;| *()(%%$^/\\\[\]]          # Next character can't be...
    [^"'><,;|()]{1,})                   # Rest of the characters can't be

    |

    ([a-zA-Z0-9_\-/]{1,}/               # Relative endpoint with /
    [a-zA-Z0-9_\-/.]{1,}                # Resource name
    \.(?:[a-zA-Z]{1,4}|action)          # Rest + extension (length 1-4 or action)
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

    |

    ([a-zA-Z0-9_\-/]{1,}/               # REST API (no extension) with /
    [a-zA-Z0-9_\-/]{3,}                 # Proper REST endpoints usually have 3+ chars
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

    |

    ([a-zA-Z0-9_\-]{1,}                 # filename
    \.(?:php|asp|aspx|jsp|json|
         action|html|js|txt|xml)        # . + extension
    (?:[\?|#][^"|']{0,}|))              # ? or # mark with parameters

  )

  (?:"|')                               # End newline delimiter

""", re.VERBOSE)

JUNK_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2",
                   ".ttf", ".eot", ".css", ".map", ".ico")
MAX_JS = 40


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Extracts hardcoded endpoints/URLs from JS files via the LinkFinder regex")
def JsLinkExtract(target: str, context: Context) -> list:
    JsUrls = [Url for Url in dict.fromkeys(context.Assets(kind="url", source=target))
              if Url.split("?")[0].lower().endswith(".js")][:MAX_JS]
    if not JsUrls:
        return []

    Assets, Seen = [], set()
    with ThreadPoolExecutor(max_workers=max(1, min(context.concurrency, 20))) as Pool:
        Futures = {Pool.submit(http.Get, Url, timeout=12, rate=context.rate): Url for Url in JsUrls}
        for Future in as_completed(Futures):
            JsUrl = Futures[Future]
            try:
                Response = Future.result()
            except Exception:
                continue
            if not Response.status or Response.status >= 400 or not Response.text:
                continue
            # Catch-all HTML served for a .js path
            if Response.headers.get("Content-Type", "").lower().startswith("text/html"):
                continue
            for Link in Extract(Response.text):
                Resolved = Resolve(Link, JsUrl)
                if not Resolved or Resolved in Seen:
                    continue
                try:
                    Parsed = urllib.parse.urlparse(Resolved)
                    Host = Parsed.hostname or target
                except ValueError:
                    continue
                if Parsed.path.lower().endswith(JUNK_EXTENSIONS):
                    continue
                Seen.add(Resolved)
                Assets.append(Asset(Resolved, "url", source=Host.lower(), module="js-link-extract"))
    return Assets


def Extract(text: str) -> list[str]:
    return [Found.group(1) for Found in REGEX.finditer(text)]


def Resolve(link: str, url: str) -> str | None:
    if link.startswith(("http://", "https://")):
        return link
    if link.startswith("//"):
        return "https:" + link
    # Relative paths resolve against the JS file
    if "/" in link:
        try:
            return urllib.parse.urljoin(url, link)
        except ValueError:
            return None
    return None
