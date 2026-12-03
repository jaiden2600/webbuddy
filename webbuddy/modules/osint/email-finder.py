import html
import re
import time

from webbuddy.sdk import Asset, Context, Finding, Module, http

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.150 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/64.0.3282.24 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 10; SM-A205U) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.86 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
]

# Engine: (template, pages, results per page)
# {page} 0-based page, {offset} 0-based result index, {start} 1-based result index
ENGINES = {
    "Bing":   ("https://www.bing.com/search?q=inbody:'@{query}'&count=50&first={start}&FORM=PERE", 4, 50),
    "Yandex": ("https://yandex.com/search/?text=inbody:\"%40{query}\"&numdoc=50&p={page}",         3, 50),
    "Baidu":  ("https://www.baidu.com/s?ie=utf-8&wd=inbody:\"@{query}\"&rn=50&pn={offset}",        3, 50),
}

# Highlight tags split addresses; other tags separate text
INLINE_TAG_RE = re.compile(r"</?(?:b|strong|em|i|span|mark)(?:\s[^>]*)?>", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")


@Module(description="Finds company email addresses via Bing/Yandex/Baidu (inbody:@domain search)")
def EmailFinder(target: str, context: Context) -> list:
    Domain = target.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    if "." not in Domain or Domain.rsplit(".", 1)[-1].isdigit():
        return []

    # Domain must end the address, not prefix a longer one
    EmailRegex = re.compile(r"[a-zA-Z0-9_.+-]+@" + re.escape(Domain) + r"(?![\w-]|\.[\w-])", re.IGNORECASE)
    Found = set()
    for Template, Pages, Size in ENGINES.values():
        Found |= SearchEngine(Domain, Template, Pages, Size, EmailRegex, context.rate)

    if not Found:
        return []

    Emails = sorted(Found)
    Results = [Asset(Email, "email", source=Domain, module="email-finder") for Email in Emails]
    Results.append(Finding(
        f"{len(Emails)} email address(es) discovered via search engines", Domain,
        severity="info", module="email-finder", evidence="\n".join(Emails)))
    return Results


def SearchEngine(domain: str, template: str, pages: int, size: int, regex: re.Pattern,
                 rate: float) -> set[str]:
    # Stop early when a page repeats the last
    Emails, LastText = set(), None
    for Page in range(pages):
        Url = template.format(query=domain, page=Page, offset=Page * size, start=Page * size + 1)
        Response = http.Get(Url, headers={"User-Agent": USER_AGENTS[Page % len(USER_AGENTS)]}, timeout=8,
                            rate=rate, isExternal=True)
        if not Response.status or not Response.text or Response.text == LastText:
            break
        LastText = Response.text
        Emails |= ExtractEmails(Response.text, regex)
        if rate <= 0:
            time.sleep(0.3)
    return Emails


def ExtractEmails(text: str, regex: re.Pattern) -> set[str]:
    # Strip highlight markup so split addresses rejoin
    Clean = html.unescape(TAG_RE.sub(" ", INLINE_TAG_RE.sub("", text)))
    return {Email.lower() for Email in regex.findall(Clean)}
