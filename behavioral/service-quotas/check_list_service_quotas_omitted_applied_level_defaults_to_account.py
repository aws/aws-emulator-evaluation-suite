"""list-service-quotas-omitted-applied-level-defaults-to-account."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-service-quotas-omitted-applied-level-defaults-to-account"
GROUP = "representation"
SERVICES = ["service-quotas"]

# OpenSearch lists account quotas beside one whose context is scoped to each domain.
_SERVICE = "es"
# The fields of an applied quota that the level filter must not change.
_FIELDS = ("Value", "Adjustable", "GlobalQuota", "QuotaAppliedAtLevel", "QuotaContext")


def _throttle_safe(fn, **kwargs):
    """Run one list call, waiting out TooManyRequestsException with bounded backoff."""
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


def _walk(ctx, sq, **filters) -> list[dict]:
    """Every quota ListServiceQuotas returns for ``filters``, following NextToken to its end."""
    items: list[dict] = []
    token = None
    while True:
        assert (ctx.time_left() or 900.0) > 20, "ran out of time while paging ListServiceQuotas"
        req = dict(ServiceCode=_SERVICE, MaxResults=100, **filters)
        if token:
            req["NextToken"] = token
        page = _throttle_safe(sq.list_service_quotas, **req)
        items.extend(page["Quotas"])
        token = page.get("NextToken")
        if not token:
            return items


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListServiceQuotas without QuotaAppliedAtLevel lists the same applied quotas as
    QuotaAppliedAtLevel=ACCOUNT, with the same values and contexts, each reported at level ACCOUNT.
    """
    sq = ctx.client("service-quotas")

    implicit = _walk(ctx, sq)
    explicit = _walk(ctx, sq, QuotaAppliedAtLevel="ACCOUNT")

    assert explicit, f"ListServiceQuotas for {_SERVICE!r} at level ACCOUNT returned no quotas"
    implicit_codes = [q["QuotaCode"] for q in implicit]
    explicit_codes = [q["QuotaCode"] for q in explicit]
    assert len(implicit_codes) == len(set(implicit_codes)), (
        f"the unfiltered walk repeated quota codes: {sorted(implicit_codes)!r}"
    )
    assert set(implicit_codes) == set(explicit_codes), (
        f"omitting QuotaAppliedAtLevel differs from ACCOUNT: only without the filter "
        f"{sorted(set(implicit_codes) - set(explicit_codes))!r}, only with ACCOUNT "
        f"{sorted(set(explicit_codes) - set(implicit_codes))!r}"
    )

    by_code = {q["QuotaCode"]: q for q in explicit}
    changed = {
        q["QuotaCode"]: [f for f in _FIELDS if q.get(f) != by_code[q["QuotaCode"]].get(f)]
        for q in implicit
    }
    changed = {code: fields for code, fields in changed.items() if fields}
    assert not changed, f"omitting the filter changed these fields from ACCOUNT: {changed!r}"

    levels = {q["QuotaCode"]: q.get("QuotaAppliedAtLevel") for q in implicit}
    off_level = {code: lvl for code, lvl in levels.items() if lvl != "ACCOUNT"}
    assert not off_level, f"unfiltered quotas not reported at level ACCOUNT: {off_level!r}"

    for q in implicit:
        assert q["ServiceCode"] == _SERVICE, (
            f"quota {q['QuotaCode']!r} carries service code {q['ServiceCode']!r}, not {_SERVICE!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
