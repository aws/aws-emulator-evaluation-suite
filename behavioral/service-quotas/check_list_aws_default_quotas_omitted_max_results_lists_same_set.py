"""list-aws-default-quotas-omitted-max-results-lists-same-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-aws-default-quotas-omitted-max-results-lists-same-set"
GROUP = "pagination"
SERVICES = ["service-quotas"]

# Elastic Load Balancing lists more default quotas than one default-size page holds.
_SERVICE = "elasticloadbalancing"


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


def _walk(ctx, sq, **sizing) -> tuple[dict[str, float], list[int]]:
    """(QuotaCode -> default Value, page sizes) over the walk, following NextToken until absent."""
    values: dict[str, float] = {}
    sizes: list[int] = []
    token = None
    while True:
        assert (ctx.time_left() or 900.0) > 20, "ran out of time paging ListAWSDefaultServiceQuotas"
        req = {"ServiceCode": _SERVICE, **sizing}
        if token:
            req["NextToken"] = token
        page = _throttle_safe(sq.list_aws_default_service_quotas, **req)
        sizes.append(len(page["Quotas"]))
        for q in page["Quotas"]:
            assert q["QuotaCode"] not in values, f"quota {q['QuotaCode']!r} was listed twice"
            values[q["QuotaCode"]] = q["Value"]
        token = page.get("NextToken")
        if not token:
            return values, sizes


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAWSDefaultServiceQuotas without MaxResults bounds its first page below the whole set and
    returns a NextToken, and the walk still lists every default quota, with the same values, that a
    MaxResults=100 walk lists.
    """
    sq = ctx.client("service-quotas")

    implicit, implicit_sizes = _walk(ctx, sq)
    explicit, _ = _walk(ctx, sq, MaxResults=100)

    assert explicit, f"the MaxResults=100 walk listed no {_SERVICE!r} default quotas"
    assert len(implicit_sizes) > 1, (
        f"without MaxResults all {len(implicit)} {_SERVICE!r} default quotas came on one page"
    )
    assert 0 < implicit_sizes[0] < len(explicit), (
        f"the first page without MaxResults held {implicit_sizes[0]} of {len(explicit)} quotas"
    )
    assert set(implicit) == set(explicit), (
        f"omitting MaxResults changed the listed quotas: only without it "
        f"{sorted(set(implicit) - set(explicit))!r}, only with 100 "
        f"{sorted(set(explicit) - set(implicit))!r}"
    )
    differing = {c: (implicit[c], explicit[c]) for c in explicit if implicit[c] != explicit[c]}
    assert not differing, f"default values differ between the two walks: {differing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
