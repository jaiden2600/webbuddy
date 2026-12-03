# Salesforce Experience Cloud guest over-exposure
# Read-only: samples field names and counts, never bulk values

import json
import re
import urllib.parse

from webbuddy.sdk import Finding, Module, Option, http

AURA_PATH = "/s/sfsites/aura"
CONTEXT_PATHS = ("/s/", "/")
COMMUNITY_APP = "siteforce:communityApp"

# Read-only controller action descriptors
GET_CONFIG_DATA = ("serviceComponent://ui.force.components.controllers."
                   "hostConfig.HostConfigController/ACTION$getConfigData")
GET_LISTS = "aura://ListUiController/ACTION$getListsByObjectName"
GET_LIST_RECORDS = "aura://ListUiController/ACTION$getListRecordsByName"
GET_RECORD_FIELDS = "aura://RecordUiController/ACTION$getRecordWithFields"

FINGERPRINT_MARKS = ("fwuid", COMMUNITY_APP, "window.$A", "aura.context",
                     "sfdcPage", "/s/sfsites/", "auraConfig", "LWRErrorPage")
SALESFORCE_HOSTS = (".force.com", ".my.salesforce-sites.com",
                    ".lightning.force.com", ".site.com", ".salesforce.com")

# Sensitive objects and their severity; others report Low
SENSITIVE_OBJECTS = {
    "ContentVersion":      "critical",  # 068 -- downloadable file bodies
    "ContentDocument":     "critical",
    "ContentDocumentLink": "high",
    "User":                "high",
    "Contact":             "high",
    "Lead":                "high",
    "Case":                "high",
    "Account":             "high",
    "Opportunity":         "high",
    "Order":               "medium",
    "CaseComment":         "high",
    "FeedItem":            "medium",
    "Attachment":          "critical",
}
FILE_PREFIXES = {"068": "ContentVersion", "069": "ContentDocument", "00P": "Attachment"}

# Hard caps to stay polite
MAX_OBJECTS = 200  # per-object access probes, overridable via option
SAMPLE_RECORDS = 3  # fields captured from at most this many records
MAX_COUNT_PAGES = 5  # nextPageToken hops followed only to count, not read
MODULE_NAME = "salesforce-aura"
APEX_DESCRIPTOR = re.compile(r"apex://([\w.]+)/ACTION\$(\w+)")
FWUID_PATTERN = re.compile(r'"fwuid"\s*:\s*"([^"]+)"')
APP_ID_PATTERN = re.compile(
    r'"(APPLICATION@markup://' + re.escape(COMMUNITY_APP) + r')"\s*:\s*"([^"]+)"')


@Module(dependencies=["http-probe"], severity="high",
        description="Detects Salesforce Experience Cloud guest-user data over-exposure "
                    "via the Aura endpoint (read-only, scoped, rate-limited)",
        options=[
            Option("salesforce-max-objects", "Max objects to access-probe (default 200)", default=None),
            Option("salesforce-apex", "Also invoke exposed guest Apex descriptors (off by default)", default=None),
        ])
def SalesforceAura(target, context):
    if context.scope and not context.scope.IsInScope(target):
        return []

    BaseUrl = target if target.startswith("http") else f"https://{target}"
    BaseUrl = BaseUrl.rstrip("/")
    Host = urllib.parse.urlparse(BaseUrl).hostname or target

    Html, CookieHit = Fingerprint(BaseUrl, Host, context.rate)
    if Html is None and not CookieHit:
        return []

    # No fwuid, nothing to test
    AuraContext = BuildContext(Html)
    if not AuraContext:
        return []

    PageUri = urllib.parse.urlparse(BaseUrl).path or "/s/"

    # getConfigData success is the base finding
    ConfigState, ConfigValue = CallAction(BaseUrl, GET_CONFIG_DATA, {}, AuraContext, PageUri, context.rate)
    if ConfigState != "SUCCESS" or not isinstance(ConfigValue, dict):
        return []

    OrgDomain = DeepFind(ConfigValue, "defaultOrgDomain") or Host
    ObjectMap = DeepFind(ConfigValue, "apiNamesToKeyPrefixes") or {}
    if not isinstance(ObjectMap, dict):
        ObjectMap = {}

    Findings = [Finding(
        "Salesforce Aura guest context exposed (getConfigData)", BaseUrl,
        severity="info", module=MODULE_NAME,
        evidence=(f"Guest getConfigData succeeded. Internal org domain: {OrgDomain}. "
                  f"{len(ObjectMap)} object API name(s) enumerated from apiNamesToKeyPrefixes. "
                  f"This is an information leak; object access is probed below."),
        metadata={"host": Host, "object": None, "state": "config_leaked",
                  "org_domain": OrgDomain, "object_count": len(ObjectMap),
                  "record_count": 0, "sample_fields": [], "severity": "info"})]

    # Access probe plus capped record read per reachable object
    MaxObjects = ResolveMaxObjects(context)
    for ObjectApiName in sorted(ObjectMap)[:MaxObjects]:
        KeyPrefix = str(ObjectMap.get(ObjectApiName, ""))
        Row = ProbeObject(BaseUrl, Host, ObjectApiName, KeyPrefix, AuraContext, PageUri, context.rate)
        if Row:
            Findings.append(Row)

    # Apex invocation only when opted in
    Findings += ApexChecks(BaseUrl, Host, Html, AuraContext, PageUri, context)
    return Findings


def Fingerprint(baseUrl, host, rate):
    # (html, cookieHit)
    Html = None
    CookieHit = False
    for Path in CONTEXT_PATHS:
        Response = http.Get(baseUrl + Path, timeout=12, rate=rate)
        if not Response.status:
            continue
        if HasBrowserIdCookie(Response.headers):
            CookieHit = True
        Decoded = urllib.parse.unquote(Response.text or "")
        if any(Mark in Decoded for Mark in FINGERPRINT_MARKS):
            return Decoded, CookieHit
        if Html is None and Response.text:
            Html = Decoded
    HostLooksSalesforce = any(host.endswith(Suffix) for Suffix in SALESFORCE_HOSTS)
    if HostLooksSalesforce or CookieHit:
        return Html, CookieHit
    return None, False


def HasBrowserIdCookie(headers):
    for Key, Value in (headers or {}).items():
        if Key.lower() in ("set-cookie", "set-cookie2") and "browserid" in str(Value).lower():
            return True
    return False


def BuildContext(html):
    # Minimal guest aura.context from the page
    if not html:
        return None
    FwuidMatch = FWUID_PATTERN.search(html)
    if not FwuidMatch:
        return None
    Fwuid = FwuidMatch.group(1)
    AppMatch = APP_ID_PATTERN.search(html)
    Loaded = {}
    if AppMatch:
        Loaded[AppMatch.group(1)] = AppMatch.group(2)
    return {"mode": "PROD", "fwuid": Fwuid, "app": COMMUNITY_APP,
            "loaded": Loaded, "dn": [], "globals": {}, "uad": False}


def CallAction(baseUrl, descriptor, parameters, aura, pageUri, rate):
    # One Aura POST: (state, returnValue)
    Message = {"actions": [{
        "id": "0;a", "descriptor": descriptor,
        "callingDescriptor": "UNKNOWN", "params": parameters}]}
    Form = {
        "message":      json.dumps(Message),
        "aura.context": json.dumps(aura),
        "aura.pageURI": pageUri,
        "aura.token":   "null",
    }
    Headers = {"Content-Type": "application/x-www-form-urlencoded",
               "X-SFDC-Page-Scope-Id": "", "Accept": "*/*"}
    Response = http.Post(baseUrl + AURA_PATH, data=Form, headers=Headers, timeout=15, rate=rate)
    if not Response.status:
        return "", None
    Parsed = ParseAura(Response.text)
    if not isinstance(Parsed, dict):
        return "", None
    Actions = Parsed.get("actions") or []
    if not Actions:
        # Framework-level error still proves the endpoint is live
        return "ERROR", None
    First = Actions[0]
    return First.get("state", ""), First.get("returnValue")


def ProbeObject(baseUrl, host, objectApiName, keyPrefix, aura, pageUri, rate):
    # Denied objects aren't findings; reachable ones get a capped sample read
    ListState, ListValue = CallAction(
        baseUrl, GET_LISTS, {"objectApiName": objectApiName, "pageSize": 5},
        aura, pageUri, rate)
    if ListState != "SUCCESS":
        return None

    ListViews = ExtractListViews(ListValue)
    if not ListViews:
        # Reachable but no list view: accessible, no records
        return MakeObjectFinding(baseUrl, host, objectApiName, keyPrefix,
                                 "accessible", 0, [], False)

    Fields, RecordCount, SawData = ReadRecords(
        baseUrl, objectApiName, ListViews[0], aura, pageUri, rate)
    State = "records_readable" if SawData else "accessible"
    return MakeObjectFinding(baseUrl, host, objectApiName, keyPrefix,
                             State, RecordCount, Fields, SawData)


def ReadRecords(baseUrl, objectApiName, listViewApiName, aura, pageUri, rate):
    # Field names from a few records, then count only
    State, Value = CallAction(
        baseUrl, GET_LIST_RECORDS,
        {"objectApiName": objectApiName, "listViewApiName": listViewApiName,
         "pageSize": SAMPLE_RECORDS, "pageToken": "0"},
        aura, pageUri, rate)
    if State != "SUCCESS":
        return [], 0, False

    Records = ExtractRecords(Value)
    Fields = SampleFieldNames(Records)
    Count = len(Records)
    SawData = Count > 0

    Token = DeepFind(Value, "nextPageToken")
    Pages = 0
    while Token and Pages < MAX_COUNT_PAGES:
        Pages += 1
        NextState, NextValue = CallAction(
            baseUrl, GET_LIST_RECORDS,
            {"objectApiName": objectApiName, "listViewApiName": listViewApiName,
             "pageSize": SAMPLE_RECORDS, "pageToken": str(Token)},
            aura, pageUri, rate)
        if NextState != "SUCCESS":
            break
        Count += len(ExtractRecords(NextValue))
        Token = DeepFind(NextValue, "nextPageToken")
    return Fields, Count, SawData


def MakeObjectFinding(baseUrl, host, objectApiName, keyPrefix, state, recordCount, fields, sawData):
    Severity = RateObject(objectApiName, keyPrefix, sawData)
    IsFile = keyPrefix[:3] in FILE_PREFIXES or objectApiName in ("ContentVersion", "ContentDocument", "Attachment")
    Title = f"Salesforce guest {StateLabel(state)}: {objectApiName}"
    Evidence = (f"Guest user can {StateLabel(state)} object {objectApiName!r} "
                f"(keyPrefix {keyPrefix or '?'}) on {host}.")
    if sawData:
        Evidence += f" {recordCount} record(s) readable; sample columns: {', '.join(fields) or 'n/a'}."
    if IsFile and sawData:
        Evidence += " File object -- record bodies are downloadable (crown-jewel exposure)."
    return Finding(Title, baseUrl, severity=Severity, module=MODULE_NAME, evidence=Evidence,
                   metadata={"host": host, "object": objectApiName, "key_prefix": keyPrefix,
                             "state": state, "record_count": recordCount,
                             "sample_fields": fields, "is_file_object": IsFile,
                             "severity": Severity})


def RateObject(objectApiName, keyPrefix, sawData):
    # No records read caps severity at Low
    if not sawData:
        return "low"
    if keyPrefix[:3] in FILE_PREFIXES:
        return "critical"
    return SENSITIVE_OBJECTS.get(objectApiName, "low")


def ApexChecks(baseUrl, host, html, aura, pageUri, context):
    # Invoked once each, and only with --salesforce-apex
    Descriptors = []
    Seen = set()
    for ClassName, Method in APEX_DESCRIPTOR.findall(html or ""):
        Key = f"apex://{ClassName}/ACTION${Method}"
        if Key not in Seen:
            Seen.add(Key)
            Descriptors.append((ClassName, Method, Key))
    if not Descriptors:
        return []

    ShouldInvoke = IsTruthy(context.Option("salesforce-apex"))
    Names = ", ".join(sorted(f"{ClassName}.{Method}" for ClassName, Method, Descriptor in Descriptors))
    Findings = [Finding(
        "Salesforce guest Apex endpoints referenced", baseUrl,
        severity="info", module=MODULE_NAME,
        evidence=(f"{len(Descriptors)} custom Apex descriptor(s) referenced by the "
                  f"community: {Names}. Re-run with --salesforce-apex 1 to test guest "
                  f"invocation." if not ShouldInvoke else
                  f"{len(Descriptors)} custom Apex descriptor(s) referenced: {Names}."),
        metadata={"host": host, "object": None, "state": "apex_referenced",
                  "record_count": 0, "sample_fields": [], "severity": "info",
                  "apex": [Descriptor for ClassName, Method, Descriptor in Descriptors]})]

    if not ShouldInvoke:
        return Findings

    for ClassName, Method, Descriptor in Descriptors:
        State, Value = CallAction(baseUrl, Descriptor, {}, aura, pageUri, context.rate)
        if State == "SUCCESS":
            Findings.append(Finding(
                f"Salesforce guest Apex invokable: {ClassName}.{Method}", baseUrl,
                severity="medium", module=MODULE_NAME,
                evidence=(f"Guest invocation of {Descriptor} returned SUCCESS (no arguments). "
                          f"Review the method for data exposure or state change."),
                metadata={"host": host, "object": None, "state": "apex_invokable",
                          "record_count": 0, "sample_fields": [], "severity": "medium",
                          "apex_descriptor": Descriptor}))
    return Findings


def ParseAura(text):
    # Strip while(1); / comment guard prefixes
    if not text:
        return None
    Start = text.find("{")
    if Start < 0:
        return None
    try:
        return json.loads(text[Start:])
    except (ValueError, TypeError):
        return None


def ExtractListViews(value):
    # List-view API names, wherever the platform nests them
    Lists = DeepFind(value, "lists")
    Out = []
    if isinstance(Lists, list):
        for Item in Lists:
            if isinstance(Item, dict):
                Name = Item.get("apiName") or Item.get("developerName") or Item.get("id")
                if Name:
                    Out.append(str(Name))
    return Out


def ExtractRecords(value):
    # Nested as {records: {records: [...]}} or {records: [...]}
    Direct = DeepFind(value, "records")
    if isinstance(Direct, dict):
        Inner = Direct.get("records")
        if isinstance(Inner, list):
            return [Record for Record in Inner if isinstance(Record, dict)]
    if isinstance(Direct, list):
        return [Record for Record in Direct if isinstance(Record, dict)]
    return []


def SampleFieldNames(records):
    # Field names only; values dropped so no PII persists
    Names = []
    Seen = set()
    for Record in records[:SAMPLE_RECORDS]:
        Fields = Record.get("fields")
        if isinstance(Fields, dict):
            for Name in Fields:
                if Name not in Seen:
                    Seen.add(Name)
                    Names.append(Name)
    return Names


def DeepFind(data, key, depth=0):
    # First nested value under key, bounded depth
    if depth > 8:
        return None
    if isinstance(data, dict):
        if key in data:
            return data[key]
        for Value in data.values():
            Found = DeepFind(Value, key, depth + 1)
            if Found is not None:
                return Found
    elif isinstance(data, list):
        for Item in data:
            Found = DeepFind(Item, key, depth + 1)
            if Found is not None:
                return Found
    return None


def ResolveMaxObjects(context):
    Raw = context.Option("salesforce-max-objects")
    try:
        Value = int(Raw)
        return max(1, min(Value, MAX_OBJECTS * 5))
    except (TypeError, ValueError):
        return MAX_OBJECTS


def StateLabel(state):
    return {"records_readable": "read records from",
            "accessible": "access"}.get(state, state)


def IsTruthy(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on") if value is not None else False
