from concurrent.futures import ThreadPoolExecutor

from webbuddy.sdk import Finding, Module, http

BURST = 10
ACTION_KEYWORDS = (
    "redeem", "claim", "coupon", "promo", "voucher", "apply", "vote", "transfer",
    "withdraw", "purchase", "checkout", "enroll", "invite", "activate", "unlock",
    "gift", "reward", "referral", "signup", "register",
)


@Module(dependencies=["passive-url-extract", "web-spider"],
        description="Fires a concurrent request burst at one-shot action endpoints to detect race conditions (TOCTOU)")
def RaceConditionCheck(target, context):
    Findings = []
    for Url in ActionUrls(context, target):
        Hit = RaceBurst(Url, context.rate)
        if Hit:
            SuccessCount, Total = Hit
            Findings.append(Finding(
                "Possible race condition (TOCTOU)", Url, severity="high",
                module="race-condition-check",
                evidence=f"{SuccessCount}/{Total} concurrent identical requests returned a success "
                         f"status; a correctly-guarded one-time action should allow only one. "
                         f"Manually confirm the action was applied more than once."))
    return Findings


def ActionUrls(context, host):
    Seen, Out = set(), []
    for Link in context.Assets(kind="url", source=host) + context.Assets(kind="api_endpoint", source=host):
        PathLower = Link.split("?")[0].lower()
        if any(Keyword in PathLower for Keyword in ACTION_KEYWORDS) and Link not in Seen:
            Seen.add(Link)
            Out.append(Link)
    return Out


def RaceBurst(url, rate):
    with ThreadPoolExecutor(max_workers=BURST) as Pool:
        # Submit all at once so the requests actually overlap in flight
        Futures = [Pool.submit(http.Get, url, None, None, 10, rate) for Attempt in range(BURST)]
        Responses = []
        for Future in Futures:
            try:
                Responses.append(Future.result())
            except Exception:
                continue

    SuccessCount = sum(1 for Response in Responses if IsSuccess(Response))
    Total = len(Responses)
    if Total < BURST // 2 or SuccessCount < 2:
        return None
    # A follow-up that still succeeds means the action isn't one-shot
    if IsSuccess(http.Get(url, timeout=10, rate=rate)):
        return None
    return (SuccessCount, Total)


def IsSuccess(response) -> bool:
    return bool(response.status) and 200 <= response.status < 300
