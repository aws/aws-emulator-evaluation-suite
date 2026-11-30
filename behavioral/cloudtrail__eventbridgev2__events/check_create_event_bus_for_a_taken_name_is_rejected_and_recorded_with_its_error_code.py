"""create-event-bus-for-a-taken-name-is-rejected-and-recorded-with-its-error-code."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-for-a-taken-name-is-rejected-and-recorded-with-its-error-code"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "eventbridgev2", "events"]

_HISTORY_WAIT_S = 900.0
_ACTIVE_WAIT_S = 90.0
_V1 = "events.amazonaws.com"
_V2 = "eventsv2.amazonaws.com"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateEventBus for a name already in use succeeded: {got!r}")


def _remove_v1(events, name: str):
    def undo() -> None:
        try:
            events.delete_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _remove_v2(ebv2, arn: str):
    """Delete the custom bus once it has left CREATING (InvalidStateException until then)."""

    def undo() -> None:
        for attempt in range(10):
            try:
                ebv2.delete_event_bus(EventBusArn=arn)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "InvalidStateException" or attempt == 9:
                    raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))

    return undo


def _active(ebv2, arn: str) -> None:
    deadline = time.monotonic() + _ACTIVE_WAIT_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"custom bus is {state!r}; it never became ACTIVE")
        time.sleep(2)


def _history(ct, since, name: str) -> dict:
    """CreateEventBus records naming ``name``, keyed by (eventSource, errorCode or None)."""
    seen: dict = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateEventBus"}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            rec = json.loads(ev["CloudTrailEvent"])
            if (rec.get("requestParameters") or {}).get("name") == name:
                seen.setdefault((rec.get("eventSource"), rec.get("errorCode")), []).append(rec)
    return seen


@tags(
    "axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A second CreateEventBus for a taken name is refused on both bus APIs, leaves one bus, and
    event history records the refused call beside the accepted one, with its error code.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    ct = ctx.client("cloudtrail")
    events = ctx.client("events")
    ebv2 = ctx.client("eventbridgev2")
    name = ctx.unique_name("sim2real-xsvc-dupbus-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    v1_arn = events.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": "dup"}])[
        "EventBusArn"
    ]
    ctx.on_cleanup(_remove_v1(events, name))
    v2_arn = ebv2.create_event_bus(Name=name, Tags={"sim2real": "dup"})["EventBusArn"]
    ctx.on_cleanup(_remove_v2(ebv2, v2_arn))
    _active(ebv2, v2_arn)

    v1_refusal = _refusal(
        lambda: events.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": "dup"}])
    )
    # The classic message names the bus; grade its text with the name taken out.
    v1_code, v1_text = v1_refusal[0], v1_refusal[1].replace(name, "<name>")
    assert (v1_code, v1_text) == (
        "ResourceAlreadyExistsException",
        "Event bus <name> already exists.",
    ), f"classic duplicate create answered {v1_refusal!r}"
    v2_refusal = _refusal(lambda: ebv2.create_event_bus(Name=name, Tags={"sim2real": "dup"}))
    assert v2_refusal == ("ResourceAlreadyExistsException", "Resource already exists"), (
        f"custom duplicate create answered {v2_refusal!r}"
    )

    v1_buses = [
        b["Arn"]
        for b in events.list_event_buses(NamePrefix=name)["EventBuses"]
        if b["Name"] == name
    ]
    assert v1_buses == [v1_arn], f"classic buses named for the check after refusal: {v1_buses!r}"
    v2_buses = [
        b["EventBusArn"]
        for page in ebv2.get_paginator("list_event_buses").paginate(NamePrefix=name)
        for b in page["EventBuses"]
        if b["Name"] == name
    ]
    assert v2_buses == [v2_arn], f"custom buses named for the check after refusal: {len(v2_buses)}"

    # The classic API records its refused call as UnknownError, not the code its caller gets.
    wanted = {
        (_V1, None),
        (_V2, None),
        (_V1, "UnknownError"),
        (_V2, "ResourceAlreadyExistsException"),
    }
    budget = _HISTORY_WAIT_S
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, left - 60.0)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        seen = _history(ct, since, name)
        if sum(len(recs) for recs in seen.values()) >= len(wanted):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s event history held {sorted(map(str, seen))!r}, "
                f"expected four records: {sorted(map(str, wanted))!r}"
            )
        # poll-interval: event history lags minutes and LookupEvents allows 2 calls a second
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    assert set(seen) == wanted, (
        f"CreateEventBus records by (source, errorCode) were {sorted(map(str, seen))!r}, "
        f"expected {sorted(map(str, wanted))!r}"
    )
    for key, recs in sorted(seen.items(), key=str):
        assert len(recs) == 1, f"{key!r}: {len(recs)} records, expected 1"
    v1_failed = seen[(_V1, "UnknownError")][0]
    assert "unknown error" in str(v1_failed.get("errorMessage")).lower(), (
        f"classic refusal recorded errorMessage {v1_failed.get('errorMessage')!r}"
    )
    assert v1_failed.get("responseElements") is None, (
        f"classic refusal recorded responseElements {v1_failed.get('responseElements')!r}"
    )
    v2_failed = seen[(_V2, "ResourceAlreadyExistsException")][0]
    assert "already exists" in str(v2_failed.get("errorMessage")).lower(), (
        f"custom refusal recorded errorMessage {v2_failed.get('errorMessage')!r}"
    )
    assert v2_failed.get("responseElements") is None, (
        f"custom refusal recorded responseElements {v2_failed.get('responseElements')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
