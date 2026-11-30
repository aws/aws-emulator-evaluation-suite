"""tag-resource-history-records-carry-the-tag-pair-and-the-bus-arn."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-history-records-carry-the-tag-pair-and-the-bus-arn"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "eventbridgev2", "events"]

_LOOKUP_BUDGET_S = 900.0
_READY_BUDGET_S = 90.0
_SOURCES = ("events.amazonaws.com", "eventsv2.amazonaws.com")
_TAG_KEY = "cost-centre"


def _classic_cleanup(events, name: str):
    def undo() -> None:
        try:
            events.delete_event_bus(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _custom_cleanup(ebv2, arn: str):
    """Delete the custom bus; a bus still settling answers InvalidStateException."""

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


def _wait_custom_active(ebv2, arn: str) -> None:
    deadline = time.monotonic() + _READY_BUDGET_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"custom bus stuck in {state!r}, expected ACTIVE")
        time.sleep(2)


def _tagging_records(ct, since, marker: str) -> dict:
    """TagResource records per event source whose request parameters hold ``marker``."""
    out: dict = {}
    for source in _SOURCES:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": source}],
            StartTime=since,
        )
        for page in pages:
            for ev in page["Events"]:
                if ev.get("EventName") != "TagResource":
                    continue
                record = json.loads(ev["CloudTrailEvent"])
                if marker in json.dumps(record.get("requestParameters")):
                    out.setdefault(source, []).append(record)
    return out


@tags(
    "axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """TagResource on a classic and on a custom event bus is recorded once in event history under
    the API that served it, with the bus's own ARN and the tag key and value it set.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    ct = ctx.client("cloudtrail")
    events = ctx.client("events")
    ebv2 = ctx.client("eventbridgev2")
    name = ctx.unique_name("sim2real-xsvc-tagctx-")
    marker = ctx.unique_name("cc-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    classic_arn = events.create_event_bus(
        Name=name, Tags=[{"Key": "sim2real", "Value": "tag-context"}]
    )["EventBusArn"]
    ctx.on_cleanup(_classic_cleanup(events, name))
    custom_arn = ebv2.create_event_bus(Name=name, Tags={"sim2real": "tag-context"})["EventBusArn"]
    ctx.on_cleanup(_custom_cleanup(ebv2, custom_arn))
    _wait_custom_active(ebv2, custom_arn)
    prefix = f"arn:aws:events:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(prefix + f"event-bus/{re.escape(name)}", classic_arn), (
        f"classic bus ARN {classic_arn!r} is not event-bus/<name> in this account"
    )
    assert re.fullmatch(prefix + f"event-busv2/{re.escape(name)}/[a-z0-9]{{25}}", custom_arn), (
        f"custom bus ARN {custom_arn!r} is not event-busv2/<name>/<id> in this account"
    )

    events.tag_resource(ResourceARN=classic_arn, Tags=[{"Key": _TAG_KEY, "Value": marker}])
    ebv2.tag_resource(ResourceArn=custom_arn, Tags={_TAG_KEY: marker})

    classic_tags = {
        t["Key"]: t["Value"] for t in events.list_tags_for_resource(ResourceARN=classic_arn)["Tags"]
    }
    assert classic_tags.get(_TAG_KEY) == marker, f"classic bus tags after TagResource: {classic_tags!r}"
    custom_tags = ebv2.list_tags_for_resource(ResourceArn=custom_arn)["Tags"]
    assert custom_tags.get(_TAG_KEY) == marker, f"custom bus tags after TagResource: {custom_tags!r}"

    budget = _LOOKUP_BUDGET_S
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, left - 60.0)
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        found = _tagging_records(ct, since, marker)
        if all(source in found for source in _SOURCES):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held TagResource records for {sorted(found)!r} after "
                f"{budget:.0f}s, expected both {list(_SOURCES)!r}"
            )
        # poll-interval: event history lags minutes and LookupEvents allows 2 calls a second
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)

    for source in _SOURCES:
        records = found[source]
        assert len(records) == 1, f"{source}: {len(records)} TagResource records, expected 1"
        record = records[0]
        assert record.get("eventName") == "TagResource", (
            f"{source}: record eventName {record.get('eventName')!r}, expected 'TagResource'"
        )
        assert "errorCode" not in record, (
            f"{source}: successful TagResource recorded errorCode {record.get('errorCode')!r}"
        )
    # Each API records its own request shape: a key/value list for one, a map for the other.
    expected = {
        _SOURCES[0]: {"resourceARN": classic_arn, "tags": [{"key": _TAG_KEY, "value": marker}]},
        _SOURCES[1]: {"resourceArn": custom_arn, "tags": {_TAG_KEY: marker}},
    }
    for source, params in expected.items():
        got = found[source][0].get("requestParameters")
        assert got == params, f"{source}: requestParameters {got!r}, expected {params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
