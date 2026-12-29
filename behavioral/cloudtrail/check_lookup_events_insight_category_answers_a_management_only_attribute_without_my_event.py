"""lookup-events-insight-category-answers-a-management-only-attribute-without-my-event."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-insight-category-answers-a-management-only-attribute-without-my-event"
GROUP = "lookup-events"
SERVICES = ["cloudtrail"]

# Event history indexes a call minutes after it is made, and each attribute index on its own.
_INDEX_WAIT_S = 1080.0
_PAUSE_START_S = 2.0
_PAUSE_LIMIT_S = 15.0
_REQUEST_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _expect_refused(fn) -> ClientError:
    """Run ``fn`` and hand back its ClientError; raise AssertionError if it succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call should have been refused and answered {answer!r}")


def _request_ids(ct, **query) -> set:
    """The requestID of every record LookupEvents answers for ``query``; every page is a 200."""
    found = set()
    for page in ct.get_paginator("lookup_events").paginate(**query):
        assert page["ResponseMetadata"]["HTTPStatusCode"] == 200, page["ResponseMetadata"]
        for event in page["Events"]:
            found.add(json.loads(event["CloudTrailEvent"]).get("requestID"))
    return found


def _until_listed(ct, call_id: str, deadline: float, label: str, **query) -> None:
    """Poll the default category until ``query`` lists the record of ``call_id``."""
    pause = _PAUSE_START_S
    while call_id not in _request_ids(ct, **query):
        if time.monotonic() > deadline:
            raise AssertionError(f"a {label} lookup never listed this run's call before its deadline")
        time.sleep(pause)
        pause = min(pause * 2, _PAUSE_LIMIT_S)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ResourceName or Username lookup, attributes Insights events do not support, is answered in
    the insight category without this run's management event, which the default category lists.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-insights-events-cli.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    began = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60)
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    # The Username CloudTrail records for a user or an assumed-role session is the ARN's last part.
    username = caller.rsplit("/", 1)[-1]

    # StartLogging on a trail name nobody created is refused but still recorded as management.
    phantom = ctx.unique_name("sim2real-ct-insattr-")
    exc = _expect_refused(lambda: ct.start_logging(Name=phantom))
    phantom_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{phantom}"
    answer = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    expected = ("TrailNotFoundException", f"Unknown trail: {phantom_arn} for the user: {ctx.account}")
    assert answer == expected, f"StartLogging of an absent trail answered {answer!r}, expected {expected!r}"
    call_id = exc.response["ResponseMetadata"]["RequestId"]
    assert _REQUEST_ID.fullmatch(call_id), f"the RequestId is not a lowercase UUID: {len(call_id)} chars"

    left = ctx.time_left()
    budget = _INDEX_WAIT_S if left is None else max(5.0, min(_INDEX_WAIT_S, left - 45.0))
    deadline = time.monotonic() + budget
    by_resource = [{"AttributeKey": "ResourceName", "AttributeValue": phantom}]
    _until_listed(ct, call_id, deadline, "ResourceName", StartTime=began, LookupAttributes=by_resource)
    by_user = [{"AttributeKey": "Username", "AttributeValue": username}]
    _until_listed(ct, call_id, deadline, "Username", StartTime=began, LookupAttributes=by_user)
    ending = datetime.now(timezone.utc) + timedelta(seconds=5)

    for label, attrs in (("ResourceName", by_resource), ("Username", by_user)):
        insight_ids = _request_ids(
            ct, StartTime=began, EndTime=ending, LookupAttributes=attrs, EventCategory="insight"
        )
        assert call_id not in insight_ids, (
            f"an insight-category {label} lookup listed this run's management call among "
            f"{len(insight_ids)} record(s)"
        )
    # The default category still lists it in the same closed window, under either attribute.
    for label, attrs in (("ResourceName", by_resource), ("Username", by_user)):
        again = _request_ids(ct, StartTime=began, EndTime=ending, LookupAttributes=attrs)
        assert call_id in again, (
            f"the default-category {label} lookup no longer lists this run's call "
            f"({len(again)} record(s) in the window)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
