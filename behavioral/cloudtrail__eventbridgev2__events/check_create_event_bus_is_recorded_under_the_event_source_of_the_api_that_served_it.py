"""create-event-bus-is-recorded-under-the-event-source-of-the-api-that-served-it."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-bus-is-recorded-under-the-event-source-of-the-api-that-served-it"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "eventbridgev2", "events"]

_HISTORY_BUDGET_S = 900.0
_BUS_READY_S = 90.0
_CLASSIC_SOURCE = "events.amazonaws.com"
_CUSTOM_SOURCE = "eventsv2.amazonaws.com"


def _drop_classic_bus(events, name: str):
    def undo() -> None:
        try:
            events.delete_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_custom_bus(ebv2, arn: str):
    """Delete the bus, letting a CREATING bus settle first (InvalidStateException)."""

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


def _until_active(ebv2, arn: str) -> None:
    deadline = time.monotonic() + _BUS_READY_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"custom event bus stayed {state!r}, never ACTIVE")
        time.sleep(2)


def _create_records(ct, since, bus_name: str) -> list[dict]:
    """Every CreateEventBus record in event history since ``since`` naming ``bus_name``."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateEventBus"}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            record = json.loads(ev["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("name") == bus_name:
                found.append(record)
    return found


@tags(
    "axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """A CreateEventBus call is recorded in CloudTrail event history once per API, under
    events.amazonaws.com for the classic bus and eventsv2.amazonaws.com for the custom bus.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/logging-using-cloudtrail.html
    """
    ct = ctx.client("cloudtrail")
    events = ctx.client("events")
    ebv2 = ctx.client("eventbridgev2")
    name = ctx.unique_name("sim2real-xsvc-audit-bus-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    classic = events.create_event_bus(
        Name=name, Tags=[{"Key": "sim2real", "Value": "audit-source"}]
    )
    ctx.on_cleanup(_drop_classic_bus(events, name))
    custom = ebv2.create_event_bus(Name=name, Tags={"sim2real": "audit-source"})
    custom_arn = custom["EventBusArn"]
    ctx.on_cleanup(_drop_custom_bus(ebv2, custom_arn))
    prefix = f"arn:aws:events:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(prefix + f"event-bus/{re.escape(name)}", classic["EventBusArn"]), (
        f"classic bus ARN {classic['EventBusArn']!r} is not event-bus/<name> in this account"
    )
    assert re.fullmatch(prefix + f"event-busv2/{re.escape(name)}/[a-z0-9]{{25}}", custom_arn), (
        f"custom bus ARN {custom_arn!r} is not event-busv2/<name>/<id> in this account"
    )
    _until_active(ebv2, custom_arn)

    budget = _HISTORY_BUDGET_S
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, max(left - 60.0, left / 2))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        records = _create_records(ct, since, name)
        sources = sorted(r.get("eventSource") for r in records)
        if _CLASSIC_SOURCE in sources and _CUSTOM_SOURCE in sources:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history never recorded both CreateEventBus calls in {budget:.0f}s; "
                f"sources recorded so far: {sources!r}"
            )
        # poll-interval: event history lags minutes and LookupEvents allows 2 calls a second
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    assert sources == [_CLASSIC_SOURCE, _CUSTOM_SOURCE], (
        f"expected one record per API, got event sources {sources!r}"
    )
    for record in records:
        source = record["eventSource"]
        assert record.get("eventType") == "AwsApiCall", (
            f"{source} record has eventType {record.get('eventType')!r}, expected 'AwsApiCall'"
        )
        assert record.get("readOnly") is False, (
            f"{source} record has readOnly {record.get('readOnly')!r}, expected False"
        )
        assert record.get("managementEvent") is True, (
            f"{source} record has managementEvent {record.get('managementEvent')!r}"
        )
        assert record.get("awsRegion") == ctx.region, (
            f"{source} record has awsRegion {record.get('awsRegion')!r}, expected {ctx.region!r}"
        )
        assert record.get("recipientAccountId") == ctx.account, (
            f"{source} record names a recipient account other than the caller's"
        )
        assert "errorCode" not in record, (
            f"{source} record of a successful create carries errorCode {record.get('errorCode')!r}"
        )
    by_source = {r["eventSource"]: r for r in records}
    classic_out = json.dumps(by_source[_CLASSIC_SOURCE].get("responseElements"))
    assert classic["EventBusArn"] in classic_out, (
        f"the events.amazonaws.com record's responseElements do not hold the classic bus ARN: "
        f"{classic_out[:200]!r}"
    )
    custom_out = json.dumps(by_source[_CUSTOM_SOURCE].get("responseElements"))
    assert custom_arn in custom_out, (
        f"the eventsv2.amazonaws.com record's responseElements do not hold the custom bus ARN: "
        f"{custom_out[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
