"""lookup-events-next-token-replayed-into-the-insight-category-rejected."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-next-token-replayed-into-the-insight-category-rejected"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

_TOKEN_MISMATCH = (
    "The pagination token included in this request is invalid. This can occur if you are reusing "
    "a pagination token (also known as a NextToken) from a different request. Try running the "
    "request again to get a new pagination token."
)
# Event history lists a call several minutes after it is made.
_HISTORY_BUDGET_S = 1080.0
# LookupEvents allows two requests a second per account, so the poll backs off to a slow pace.
_POLL_FIRST_S = 2.0
_POLL_CAP_S = 15.0


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A LookupEvents NextToken replayed with EventCategory insight added is refused with
    InvalidNextTokenException, while the same token with the original parameters pages on.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    # Two refused StopLogging calls on a trail name nobody holds give this run two management
    # events under one resource name and leave nothing to clean up.
    ghost = ctx.unique_name("sim2real-ct-pgcat-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    ghost_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{ghost}"
    unknown = ("TrailNotFoundException", f"Unknown trail: {ghost_arn} for the user: {ctx.account}")
    request_ids = set()
    for _ in range(2):
        exc = _refusal(lambda: ct.stop_logging(Name=ghost))
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        assert refused == unknown, f"StopLogging on an unknown trail answered {refused!r}"
        request_ids.add(exc.response["ResponseMetadata"]["RequestId"])
    assert len(request_ids) == 2, f"two calls produced {len(request_ids)} distinct request ids"

    query = {
        "StartTime": start,
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": ghost}],
    }
    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(5.0, min(_HISTORY_BUDGET_S, left - 30.0))
    deadline = time.monotonic() + budget
    pause = _POLL_FIRST_S
    while True:
        listed = {
            json.loads(e["CloudTrailEvent"]).get("requestID")
            for page in ct.get_paginator("lookup_events").paginate(**query)
            for e in page["Events"]
        }
        if request_ids <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history listed {len(request_ids & listed)} of this run's 2 calls "
                f"within {budget:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)

    first = ct.lookup_events(MaxResults=1, **query)
    token = first.get("NextToken")
    assert len(first["Events"]) == 1 and isinstance(token, str) and token, (
        f"a one-result page of two events returned {len(first['Events'])} event(s) and "
        f"token present={bool(token)}"
    )

    exc = _refusal(
        lambda: ct.lookup_events(MaxResults=1, NextToken=token, EventCategory="insight", **query)
    )
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    assert got == ("InvalidNextTokenException", _TOKEN_MISMATCH), (
        f"the token replayed into the insight category was answered {got!r}, expected "
        f"InvalidNextTokenException / {_TOKEN_MISMATCH!r}"
    )

    # The identical token with the parameters it was issued for still pages to the other event.
    second = ct.lookup_events(MaxResults=1, NextToken=token, **query)
    seen = [first["Events"][0]["EventId"]] + [e["EventId"] for e in second["Events"]]
    assert len(second["Events"]) == 1 and len(set(seen)) == 2, (
        f"the token with its own parameters returned {len(second['Events'])} event(s); "
        f"distinct event ids across both pages: {len(set(seen))}"
    )
    paged = {
        json.loads(e["CloudTrailEvent"]).get("requestID")
        for e in first["Events"] + second["Events"]
    }
    assert paged == request_ids, "the two pages do not hold exactly this run's two StopLogging calls"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
