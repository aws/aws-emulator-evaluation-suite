"""lookup-events-insight-category-excludes-my-own-management-event."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-insight-category-excludes-my-own-management-event"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

# Event history lists a call several minutes after it is made.
_HISTORY_BUDGET_S = 1080.0
# LookupEvents allows two requests a second per account, so the poll backs off to a slow pace.
_POLL_FIRST_S = 2.0
_POLL_CAP_S = 15.0


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _event_ids(ct, **kw) -> list:
    """The EventIds of every page LookupEvents answers for ``kw``."""
    ids = []
    for page in ct.get_paginator("lookup_events").paginate(**kw):
        ids.extend(e["EventId"] for e in page["Events"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A management event this run caused is found by LookupEvents with no EventCategory, and
    the same EventId or EventName lookup with EventCategory insight leaves it out.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    # A StopLogging on a trail name nobody holds is recorded as a refused management write and
    # leaves nothing behind to clean up.
    ghost = ctx.unique_name("sim2real-ct-nocat-")
    exc = _refused(lambda: ct.stop_logging(Name=ghost))
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    ghost_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{ghost}"
    expected = ("TrailNotFoundException", f"Unknown trail: {ghost_arn} for the user: {ctx.account}")
    assert got == expected, f"StopLogging on an unknown trail answered {got!r}, expected {expected!r}"
    request_id = exc.response["ResponseMetadata"]["RequestId"]

    left = ctx.time_left()
    budget = _HISTORY_BUDGET_S if left is None else max(5.0, min(_HISTORY_BUDGET_S, left - 30.0))
    deadline = time.monotonic() + budget
    pause = _POLL_FIRST_S
    while True:
        mine = None
        pages = ct.get_paginator("lookup_events").paginate(
            StartTime=start,
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": ghost}],
        )
        for page in pages:
            for event in page["Events"]:
                if json.loads(event["CloudTrailEvent"]).get("requestID") == request_id:
                    mine = event
        if mine is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history never listed this run's StopLogging within {budget:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
    record = json.loads(mine["CloudTrailEvent"])
    assert (mine["EventName"], record.get("eventCategory"), record.get("errorCode")) == (
        "StopLogging", "Management", "TrailNotFoundException"
    ), (
        f"the record is {mine['EventName']!r} / {record.get('eventCategory')!r} / "
        f"{record.get('errorCode')!r}, expected StopLogging / Management / TrailNotFoundException"
    )
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=5)

    by_id = [{"AttributeKey": "EventId", "AttributeValue": mine["EventId"]}]
    # Each lookup attribute is its own index; the EventId one may list the event later.
    pause = _POLL_FIRST_S
    while True:
        default_ids = _event_ids(ct, StartTime=start, EndTime=end, LookupAttributes=by_id)
        if default_ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"an EventId lookup never listed this run's StopLogging in {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
    assert default_ids == [mine["EventId"]], (
        f"an EventId lookup with no category returned {len(default_ids)} event(s), "
        f"expected exactly this run's StopLogging"
    )
    insight_ids = _event_ids(
        ct, StartTime=start, EndTime=end, LookupAttributes=by_id, EventCategory="insight"
    )
    assert insight_ids == [], (
        f"an EventId lookup in the insight category returned {len(insight_ids)} event(s) for a "
        f"management event"
    )
    by_name = [{"AttributeKey": "EventName", "AttributeValue": "StopLogging"}]
    # The EventName index is separate too: it must list the event before its absence means anything.
    pause = _POLL_FIRST_S
    while True:
        named_ids = _event_ids(ct, StartTime=start, EndTime=end, LookupAttributes=by_name)
        if mine["EventId"] in named_ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"an EventName lookup with no category never listed this run's StopLogging in {budget:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)
    insight_named = _event_ids(
        ct, StartTime=start, EndTime=end, LookupAttributes=by_name, EventCategory="insight"
    )
    assert mine["EventId"] not in insight_named, (
        "an EventName lookup in the insight category lists this run's StopLogging management event"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
