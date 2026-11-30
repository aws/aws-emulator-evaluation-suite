"""lookup-events-next-token-with-other-lookup-attribute-rejected."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-next-token-with-other-lookup-attribute-rejected"
GROUP = "lookup-events"
SERVICES = ["cloudtrail"]

_MARKERS = 3
_MISMATCH = "Your pagination token does not match your request"
# LookupEvents indexes a new management event in a few minutes; the wait stops at whichever
# comes first, this cap or the runner's remaining time.
_INDEX_CAP_S = 240.0


def _by(event_name: str) -> list:
    return [{"AttributeKey": "EventName", "AttributeValue": event_name}]


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _asked_for(event: dict) -> list:
    params = json.loads(event["CloudTrailEvent"]).get("requestParameters") or {}
    return list(params.get("trailNameList") or [])


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"a NextToken issued for another lookup attribute was accepted: {len(got['Events'])} events"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """LookupEvents refuses a NextToken it issued for one EventName lookup when it is sent with
    another, and the same token sent with its original lookup still returns the next page.
    """
    ct = ctx.client("cloudtrail")
    stem = ctx.unique_name("cttoken").lower()
    markers = {f"{stem}-{i}" for i in range(_MARKERS)}

    start = datetime.now(timezone.utc) - timedelta(minutes=1)
    for name in sorted(markers):
        answer = ct.describe_trails(trailNameList=[name])
        assert answer["trailList"] == [], f"DescribeTrails listed {answer['trailList']!r}"
    window = {"StartTime": start, "EndTime": datetime.now(timezone.utc) + timedelta(seconds=1)}

    deadline = time.monotonic() + _wait_budget(ctx, _INDEX_CAP_S)
    while True:
        page = ct.lookup_events(**window, LookupAttributes=_by("DescribeTrails"), MaxResults=50)
        seen = {n for e in page["Events"] for n in _asked_for(e)} & markers
        if seen == markers or time.monotonic() > deadline:
            break
        # poll-interval: LookupEvents allows two requests per second per account and Region.
        time.sleep(5)
    assert seen == markers, (
        f"LookupEvents indexed {len(seen)} of this run's {_MARKERS} DescribeTrails events "
        f"before the wait ended"
    )

    first = ct.lookup_events(**window, LookupAttributes=_by("DescribeTrails"), MaxResults=1)
    token = first.get("NextToken")
    assert token, f"one event of at least {_MARKERS} came back with no NextToken"
    assert len(first["Events"]) == 1, f"MaxResults 1 returned {len(first['Events'])} events"

    got = _refusal(
        lambda: ct.lookup_events(
            **window, LookupAttributes=_by("GetTrailStatus"), MaxResults=1, NextToken=token
        )
    )
    assert got == ("InvalidNextTokenException", _MISMATCH), (
        f"a token sent with another EventName was refused as {got!r}"
    )

    second = ct.lookup_events(
        **window, LookupAttributes=_by("DescribeTrails"), MaxResults=1, NextToken=token
    )
    assert len(second["Events"]) == 1, (
        f"the token with its own lookup returned {len(second['Events'])} events, expected 1"
    )
    assert second["Events"][0]["EventId"] != first["Events"][0]["EventId"], (
        "the token with its own lookup returned the first page again"
    )
    assert second["Events"][0]["EventName"] == "DescribeTrails", (
        f"the next page held a {second['Events'][0]['EventName']!r} event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
