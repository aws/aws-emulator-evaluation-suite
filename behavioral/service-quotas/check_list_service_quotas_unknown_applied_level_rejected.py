"""list-service-quotas-unknown-applied-level-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-service-quotas-unknown-applied-level-rejected"
GROUP = "validation"
SERVICES = ["service-quotas"]

# Lambda lists its applied quotas over more than one page.
_SERVICE = "lambda"
# A level the request-increase side names (AdjustableAtLevel) but the applied-level filter lacks.
_UNKNOWN_LEVEL = "PER_RESOURCE"


def _throttle_safe(fn, **kwargs):
    """Run one call, waiting out TooManyRequestsException with bounded backoff."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _walk(ctx, sq, level: str) -> dict[str, str | None]:
    """QuotaCode -> reported QuotaAppliedAtLevel over every page the ``level`` listing returns."""
    levels: dict[str, str | None] = {}
    token = None
    while True:
        assert (ctx.time_left() or 900.0) > 20, "ran out of time while paging ListServiceQuotas"
        req = {"ServiceCode": _SERVICE, "QuotaAppliedAtLevel": level, "MaxResults": 100}
        if token:
            req["NextToken"] = token
        page = _throttle_safe(sq.list_service_quotas, **req)
        for q in page["Quotas"]:
            levels[q["QuotaCode"]] = q.get("QuotaAppliedAtLevel")
        token = page.get("NextToken")
        if not token:
            return levels


def _refusal(fn, **kwargs) -> tuple[str, str]:
    """The (code, message) the call is refused with; an accepted call raises with its answer."""
    try:
        answer = _throttle_safe(fn, **kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"QuotaAppliedAtLevel={_UNKNOWN_LEVEL!r} was accepted: {answer!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListServiceQuotas accepts each documented QuotaAppliedAtLevel (ACCOUNT, RESOURCE, ALL) and
    refuses a value outside that enum with a validation error instead of ignoring the filter.
    RESOURCE is graded for acceptance only; ACCOUNT and ALL are walked to their last page.
    """
    sq = ctx.client("service-quotas")

    account = _walk(ctx, sq, "ACCOUNT")
    resource_page = _throttle_safe(
        sq.list_service_quotas, ServiceCode=_SERVICE, QuotaAppliedAtLevel="RESOURCE", MaxResults=100
    )
    every = _walk(ctx, sq, "ALL")

    assert account, f"level ACCOUNT listed no {_SERVICE!r} quotas"
    off_account = {c: v for c, v in account.items() if v != "ACCOUNT"}
    assert not off_account, f"level ACCOUNT returned quotas applied elsewhere: {off_account!r}"
    assert isinstance(resource_page.get("Quotas"), list), (
        f"level RESOURCE answered without a Quotas list: {sorted(resource_page)!r}"
    )
    missing = set(account) - set(every)
    assert not missing, f"level ALL omitted account-level quotas {sorted(missing)!r}"

    got = _refusal(
        sq.list_service_quotas, ServiceCode=_SERVICE, QuotaAppliedAtLevel=_UNKNOWN_LEVEL,
        MaxResults=100,
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'quotaAppliedAtLevel' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ALL, ACCOUNT, RESOURCE]",
    )
    assert got == expected, (
        f"an unknown QuotaAppliedAtLevel was refused with {got!r}"
    )

    again = _throttle_safe(
        sq.list_service_quotas, ServiceCode=_SERVICE, QuotaAppliedAtLevel="ACCOUNT", MaxResults=100
    )
    assert again["Quotas"], "the ACCOUNT listing returned no quotas after the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
