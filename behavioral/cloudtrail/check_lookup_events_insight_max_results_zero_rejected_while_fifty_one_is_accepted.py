"""lookup-events-insight-max-results-zero-rejected-while-fifty-one-is-accepted."""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-insight-max-results-zero-rejected-while-fifty-one-is-accepted"
GROUP = "lookup-events"
SERVICES = ["cloudtrail"]

# Event history shows a management call some minutes after it returns.
_EVENT_WAIT_S = 1080.0
# Lookups are rate limited per account, so the poll slows down as it goes.
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 15.0
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> ClientError:
    """The ClientError raised by ``fn``; a call that succeeds raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _wait_s(ctx) -> float:
    left = ctx.time_left()
    return _EVENT_WAIT_S if left is None else max(5.0, min(_EVENT_WAIT_S, left - 45.0))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With EventCategory insight, LookupEvents refuses MaxResults 0 with InvalidMaxResultsException
    yet answers MaxResults 1 and 51, leaving out a management event this run caused that the
    default category lists under the same MaxResults 51.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-insights-events-cli.html
    """
    ct = ctx.client("cloudtrail")
    # The SDK refuses MaxResults below 1 before sending it; this client lets the service decide.
    raw = ctx.client("cloudtrail", config=Config(parameter_validation=False))
    since = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60)

    # Deleting a trail name never created is a refused management call: a recorded event with
    # nothing left behind.
    absent_trail = ctx.unique_name("sim2real-ct-insmr-")
    refused = _refusal(lambda: ct.delete_trail(Name=absent_trail))
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    absent_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{absent_trail}"
    seen = (refused.response["Error"]["Code"], refused.response["Error"].get("Message", ""))
    want = ("TrailNotFoundException", f"Unknown trail: {absent_arn} for the user: {ctx.account}")
    assert seen == want, f"DeleteTrail of a name never created answered {seen!r}, expected {want!r}"
    call_id = refused.response["ResponseMetadata"]["RequestId"]
    assert _UUID.fullmatch(call_id), f"the RequestId is not a lowercase UUID: {len(call_id)} chars"

    by_resource = [{"AttributeKey": "ResourceName", "AttributeValue": absent_trail}]
    budget = _wait_s(ctx)
    give_up = time.monotonic() + budget
    pause = _FIRST_PAUSE_S
    listed = None
    while listed is None:
        page = ct.lookup_events(StartTime=since, LookupAttributes=by_resource, MaxResults=51)
        for event in page["Events"]:
            if json.loads(event["CloudTrailEvent"]).get("requestID") == call_id:
                listed = event
        if listed is not None:
            break
        if time.monotonic() > give_up:
            raise AssertionError(
                f"the default category never listed this run's DeleteTrail within {budget:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
    assert listed["EventName"] == "DeleteTrail", f"the listed event is {listed['EventName']!r}"
    assert _UUID.fullmatch(listed["EventId"]), (
        f"the EventId is not a lowercase UUID: {len(listed['EventId'])} chars"
    )
    until = datetime.now(timezone.utc) + timedelta(seconds=5)
    window = {"StartTime": since, "EndTime": until, "LookupAttributes": by_resource}

    # The same query in the insight category, past the 50 the guide states, is answered.
    over = ct.lookup_events(EventCategory="insight", MaxResults=51, **window)
    over_ids = [e["EventId"] for e in over["Events"]]
    assert over["ResponseMetadata"]["HTTPStatusCode"] == 200, over["ResponseMetadata"]
    assert listed["EventId"] not in over_ids, (
        f"the insight category at MaxResults 51 listed this run's management event among "
        f"{len(over_ids)} event(s)"
    )

    # Zero is out of range in the insight category and is refused with its own code.
    zero = _refusal(lambda: raw.lookup_events(EventCategory="insight", MaxResults=0, **window))
    got = (zero.response["Error"]["Code"], zero.response["Error"].get("Message", ""))
    expected = (
        "InvalidMaxResultsException",
        "A max results value of 0 is invalid. Specify max results between 1 and 1000.",
    )
    assert got == expected, f"insight MaxResults 0 answered {got!r}, expected {expected!r}"

    # Its legal neighbour, 1, is answered and still leaves the management event out.
    one = raw.lookup_events(EventCategory="insight", MaxResults=1, **window)
    assert one["ResponseMetadata"]["HTTPStatusCode"] == 200, one["ResponseMetadata"]
    one_ids = [e["EventId"] for e in one["Events"]]
    assert len(one_ids) <= 1 and listed["EventId"] not in one_ids, (
        f"insight MaxResults 1 returned {len(one_ids)} event(s), this run's among them: "
        f"{listed['EventId'] in one_ids}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
