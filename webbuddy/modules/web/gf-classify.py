import re
import urllib.parse

from webbuddy.sdk import Asset, Context, Module

# Case-insensitive substring tokens per class
GF_PARAMETERS = {
    "xss": ["q=", "s=", "search=", "lang=", "keyword=", "query=", "page=", "keywords=",
            "year=", "view=", "email=", "type=", "name=", "p=", "callback=", "jsonp=",
            "api_key=", "api=", "password=", "emailto=", "token=", "username=",
            "csrf_token=", "unsubscribe_token=", "id=", "item=", "page_id=", "month=",
            "immagine=", "list_type=", "url=", "terms=", "categoryid=", "key=", "l=",
            "begindate=", "enddate="],
    "sqli": ["id=", "select=", "report=", "role=", "update=", "query=", "user=", "name=",
             "sort=", "where=", "search=", "params=", "process=", "row=", "view=", "table=",
             "from=", "sel=", "results=", "sleep=", "fetch=", "order=", "keyword=", "column=",
             "field=", "delete=", "string=", "number=", "filter="],
    "ssrf": ["access=", "admin=", "dbg=", "debug=", "edit=", "grant=", "test=", "alter=",
             "clone=", "create=", "delete=", "disable=", "enable=", "exec=", "execute=",
             "load=", "make=", "modify=", "rename=", "reset=", "shell=", "toggle=", "adm=",
             "root=", "cfg=", "dest=", "redirect=", "uri=", "path=", "continue=", "url=",
             "window=", "next=", "data=", "reference=", "site=", "html=", "val=", "validate=",
             "domain=", "callback=", "return=", "page=", "feed=", "host=", "port=", "to=",
             "out=", "view=", "dir=", "show=", "navigation=", "open=", "file=", "document=",
             "folder=", "pg=", "php_path=", "style=", "doc=", "img=", "filename="],
    "lfi": ["file=", "document=", "folder=", "root=", "path=", "pg=", "style=", "pdf=",
            "template=", "php_path=", "doc=", "page=", "name=", "cat=", "dir=", "action=",
            "board=", "date=", "detail=", "download=", "prefix=", "include=", "inc=",
            "locate=", "show=", "site=", "type=", "view=", "content=", "layout=", "mod=",
            "conf=", "url="],
    "rce": ["daemon=", "upload=", "dir=", "download=", "log=", "ip=", "cli=", "cmd=", "exec=",
            "command=", "execute=", "ping=", "query=", "jump=", "code=", "reg=", "do=", "func=",
            "arg=", "option=", "load=", "process=", "step=", "read=", "function=", "req=",
            "feature=", "exe=", "module=", "payload=", "run=", "print="],
    "redirect": ["image_url=", "open=", "callback=", "cgi-bin/redirect.cgi", "checkout=",
                 "checkout_url=", "continue=", "data=", "dest=", "destination=", "dir=",
                 "domain=", "feed=", "file=", "file_name=", "file_url=", "folder=", "folder_url=",
                 "forward=", "from_url=", "go=", "goto=", "host=", "html=", "img_url=",
                 "load_file=", "load_url=", "login?to=", "login_url=", "logout=", "navigation=",
                 "next=", "next_page=", "out=", "page=", "page_url=", "path=", "port=", "redir=",
                 "redirect=", "redirect_to=", "redirect_uri=", "redirect_url=", "reference=",
                 "return=", "returnto=", "return_path=", "return_to=", "return_url=", "rt=",
                 "rurl=", "show=", "site=", "target=", "to=", "uri=", "url=", "val=", "validate=",
                 "view=", "window="],
    "ssti": ["template=", "preview=", "id=", "view=", "activity=", "name=", "content=", "redirect="],
    "idor": ["id=", "user=", "account=", "number=", "order=", "no=", "doc=", "key=", "email=",
             "group=", "profile=", "edit=", "report="],
    "debug_logic": ["access=", "admin=", "dbg=", "debug=", "edit=", "grant=", "test=", "alter=",
                    "clone=", "create=", "delete=", "disable=", "enable=", "exec=", "execute=",
                    "load=", "make=", "modify=", "rename=", "reset=", "shell=", "toggle=", "adm=",
                    "root=", "cfg=", "config="],
}

GF_REGEX = {Category: re.compile("|".join(re.escape(Token) for Token in Tokens), re.IGNORECASE)
            for Category, Tokens in GF_PARAMETERS.items()}
# Keyed off the value's extension
IMG_TRAVERSAL_REGEX = re.compile(r"=[^&]*\.(?:jpg|jpeg|gif|png)", re.IGNORECASE)


@Module(batch=True, dependencies=["parameter-discovery"],
        description="Classifies parameterised URLs into gf vuln classes (param-xss.txt, param-sqli.txt, ...)")
def GfClassify(targets: list[str], context: Context) -> list:
    Urls = context.Assets(kind="parameter") + [Url for Url in context.Assets(kind="url") if "=" in Url]

    Assets = []
    for Url in dict.fromkeys(Urls):
        try:
            Host = (urllib.parse.urlparse(Url).hostname or "").lower()
        except ValueError:
            continue
        for Kind in Classes(Url):
            Assets.append(Asset(Url, Kind, source=Host, module="gf-classify"))
    return Assets


def Classes(url: str) -> list[str]:
    Kinds = [f"param-{Category}" for Category, Regex in GF_REGEX.items() if Regex.search(url)]
    if IMG_TRAVERSAL_REGEX.search(url):
        Kinds.append("param-img-traversal")
    return Kinds
