"""billing-view-segments-default-period-is-current-utc-month."""
from __future__ import annotations

from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "billing-view-segments-default-period-is-current-utc-month"
GROUP = "billing-view-segments"
SERVICES = ["billing"]


def _month_bounds(now):
    """First instant of the UTC calendar month holding ``now`` and of the month after it."""
    begin = datetime(now.year, now.month, 1, tzinfo=timezone.utc)
    if now.month == 12:
        end = datetime(now.year + 1, 1, 1, tzinfo=timezone.utc)
    else:
        end = datetime(now.year, now.month + 1, 1, tzinfo=timezone.utc)
    return begin, end


def _segments(billing, **kwargs):
    """Every segment the listing returns, following nextToken to the end."""
    items, token = [], None
    for _ in range(20):
        page = billing.list_billing_view_segments(**kwargs, **({"nextToken": token} if token else {}))
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError("segment listing still returned a nextToken after 20 pages")


def _summary(items):
    """Domain and time range of each segment, as a comparable set."""
    return {
        (s.get("domain"), s["timeRange"]["beginDateInclusive"], s["timeRange"]["endDateExclusive"])
        for s in items
    }


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no time range or ARN, ListBillingViewSegments answers for the primary view over the
    current UTC calendar month: the same segments as that month and that ARN named explicitly,
    each lying inside the month with its begin before its end.
    """
    billing = ctx.client("billing")
    views = billing.list_billing_views(billingViewTypes=["PRIMARY"])["billingViews"]
    assert len(views) == 1, f"expected exactly one PRIMARY billing view, got {len(views)}"
    primary = views[0]["arn"]

    for _ in range(2):  # a month boundary between the reads moves the default period
        before = datetime.now(timezone.utc)
        defaulted = _segments(billing)
        begin, end = _month_bounds(before)
        explicit = _segments(
            billing, arn=primary, timeRange={"beginDateInclusive": begin, "endDateExclusive": end}
        )
        if _month_bounds(datetime.now(timezone.utc)) == (begin, end):
            break
    else:
        raise AssertionError("the UTC month changed during both attempts")

    assert defaulted, "ListBillingViewSegments returned no segment for the current month"
    assert _summary(defaulted) == _summary(explicit), (
        f"default listing {sorted(map(str, _summary(defaulted)))!r} differs from the explicit "
        f"current-month listing {sorted(map(str, _summary(explicit)))!r}"
    )
    for seg in defaulted:
        lo, hi = seg["timeRange"]["beginDateInclusive"], seg["timeRange"]["endDateExclusive"]
        assert begin <= lo < hi <= end, (
            f"segment {lo.isoformat()}..{hi.isoformat()} is not inside "
            f"{begin.isoformat()}..{end.isoformat()} with begin before end"
        )
        domain = seg.get("domain")
        assert isinstance(domain, str) and domain, f"segment domain {domain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
