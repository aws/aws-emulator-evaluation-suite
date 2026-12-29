"""lookup-events-event-id-value-must-be-a-uuid-rejected."""

from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lookup-events-event-id-value-must-be-a-uuid-rejected"
GROUP = "data-plane"
SERVICES = ["cloudtrail"]

# Event history can take many minutes to list a call.
_HISTORY_WAIT_S = 900.0
# LookupEvents serves two requests a second per account, so polling backs off.
_FIRST_PAUSE_S = 2.0
_MAX_PAUSE_S = 15.0
_NOT_A_UUID = "EventId must be a valid UUID."


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the lookup was accepted with {len(resp.get('Events', []))} events instead of refused"
    )


def _wait_for_record(ct, since, request_id, deadline) -> dict:
    """The DescribeTrails event carrying ``request_id``, polled until event history has it."""
    attrs = [{"AttributeKey": "EventName", "AttributeValue": "DescribeTrails"}]
    pause = _FIRST_PAUSE_S
    while True:
        pages = ct.get_paginator("lookup_events").paginate(StartTime=since, LookupAttributes=attrs)
        for page in pages:
            for ev in page["Events"]:
                if json.loads(ev["CloudTrailEvent"]).get("requestID") == request_id:
                    return ev
        if time.monotonic() > deadline:
            raise AssertionError(
                "event history never listed this run's DescribeTrails call by its request id"
            )
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)


def _ids_for(ct, event_id: str) -> list:
    """EventIds an EventId lookup returns, every page read."""
    out = []
    attrs = [{"AttributeKey": "EventId", "AttributeValue": event_id}]
    for page in ct.get_paginator("lookup_events").paginate(LookupAttributes=attrs):
        out.extend(ev["EventId"] for ev in page["Events"])
    return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An EventId lookup takes only a hyphenated UUID: this run's own EventId finds its event and a
    fresh or upper-cased UUID finds none, while braced, unhyphenated, padded or truncated forms
    are refused.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
    """
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(
        seconds=30
    )
    ghost = ctx.unique_name("sim2real-ct-eventid-")
    described = ct.describe_trails(trailNameList=[ghost], includeShadowTrails=False)
    assert described["trailList"] == [], (
        f"DescribeTrails named only a trail that was never made yet listed {described['trailList']!r}"
    )
    request_id = described["ResponseMetadata"]["RequestId"]

    left = ctx.time_left()
    budget = _HISTORY_WAIT_S if left is None else max(5.0, min(_HISTORY_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    own = _wait_for_record(ct, since, request_id, deadline)
    event_id = own["EventId"]
    assert str(uuid.UUID(event_id)) == event_id, (
        f"the EventId LookupEvents reports is not a lower-case hyphenated UUID: {event_id!r}"
    )

    # Positive control: the exact EventId resolves to this one record and nothing else.
    pause = _FIRST_PAUSE_S
    exact = _ids_for(ct, event_id)
    # The EventId index can list the record later than the EventName index did.
    while not exact and time.monotonic() < deadline:
        time.sleep(pause)
        pause = min(pause * 2, _MAX_PAUSE_S)
        exact = _ids_for(ct, event_id)
    assert exact == [event_id], f"an EventId lookup of this run's event returned {exact!r}"

    # An upper-case spelling passes the UUID check but is matched case-sensitively, so finds none.
    upper = _ids_for(ct, event_id.upper())
    assert upper == [], f"the upper-case EventId lookup returned {upper!r}"

    # A well-formed UUID no event has is accepted and matches nothing.
    fresh = str(uuid.uuid4())
    unused = _ids_for(ct, fresh)
    assert unused == [], f"an EventId no event carries matched {unused!r}"

    malformed = {
        "braced": "{" + event_id + "}",
        "unhyphenated": event_id.replace("-", ""),
        "leading space": " " + event_id,
        "truncated": event_id[:-1],
        "urn form": "urn:uuid:" + event_id,
    }
    for why, value in malformed.items():
        got = _refusal(
            lambda v=value: ct.lookup_events(
                LookupAttributes=[{"AttributeKey": "EventId", "AttributeValue": v}]
            )
        )
        assert got == ("InvalidLookupAttributesException", _NOT_A_UUID), (
            f"the {why} spelling of this run's EventId was refused with {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
