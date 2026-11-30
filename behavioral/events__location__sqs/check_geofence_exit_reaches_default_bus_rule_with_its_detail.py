"""geofence-exit-reaches-default-bus-rule-with-its-detail."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "geofence-exit-reaches-default-bus-rule-with-its-detail"
GROUP = "geofence-events"
SERVICES = ["events", "location", "sqs"]

# A custom source the rules also match, used only to prove the wiring is live.
_MARKER = "com.example.readiness"

# A 1-degree square, counter-clockwise, and one point inside it and one outside.
_RING = [[20.0, 30.0], [21.0, 30.0], [21.0, 31.0], [20.0, 31.0], [20.0, 30.0]]
_INSIDE = [20.5, 30.5]
_OUTSIDE = [23.5, 33.5]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _prime(events, sqs, url: str, resources: list, detail_type: str, detail: dict) -> None:
    """Resend a marker event the rule also matches until the queue holds it, so the rule and the
    queue policy are in effect before any device moves; events published earlier are not replayed.
    """
    marker = uuid.uuid4().hex
    for _ in range(10):
        sent = events.put_events(Entries=[{
            "Source": _MARKER, "DetailType": detail_type, "Resources": resources,
            "Detail": json.dumps(dict(detail, Marker=marker)),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
            arrived = False
            for msg in got.get("Messages", []):
                arrived = arrived or json.loads(msg["Body"])["detail"].get("Marker") == marker
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if arrived:
                return
    raise AssertionError("the rule never delivered its marker event to the queue")


def _drain(sqs, url: str, seen: dict) -> None:
    """Receive what the queue holds into ``seen``, keyed by event id, and delete it."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        if json.loads(msg["Body"])["source"] != "aws.geo":
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            continue
        event = json.loads(msg["Body"])
        seen[event["id"]] = event
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _await_event(sqs, url: str, seen: dict, kind: str, budget_s: float) -> dict:
    """Poll until an event whose detail.EventType is ``kind`` has arrived; raise at the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        _drain(sqs, url, seen)
        hits = [e for e in seen.values() if e.get("detail", {}).get("EventType") == kind]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no {kind} event within {budget_s}s; events seen: {list(seen.values())!r}"
            )
        time.sleep(1)


def _stamp(offset_s: float) -> datetime:
    return datetime.now(timezone.utc) + timedelta(seconds=offset_s)


def _settle(geo, trackers: dict, position: list, tag: str, drain, arrived, also=()) -> dict:
    """Report a fresh device at ``position`` to each tracker every 15 s, at most 10 times, until
    every tracker's ENTER has arrived, sending the same to ``also``; return each one's device.
    """
    found: dict = {}
    for attempt in range(10):
        device = f"{tag}-{attempt}"
        for name in [n for n in trackers if n not in found] + list(also):
            out = geo.batch_update_device_position(
                TrackerName=name,
                Updates=[{"DeviceId": device, "SampleTime": datetime.now(timezone.utc)
                          - timedelta(seconds=1), "Position": position}],
            )
            assert out["Errors"] == [], f"update on {name!r} was refused: {out['Errors']!r}"
        start = time.monotonic()
        while time.monotonic() - start < 15 and len(found) < len(trackers):
            drain()
            for event in arrived():
                for name, arn in trackers.items():
                    if (name not in found and arn in event["resources"]
                            and event["detail"]["EventType"] == "ENTER"):
                        found[name] = event["detail"]["DeviceId"]
        if len(found) == len(trackers):
            return found
    raise AssertionError(f"ENTER arrived for {sorted(found)!r} of {sorted(trackers)!r} trackers")


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A device whose position moves out of a geofence makes Location publish an aws.geo
    "Location Geofence Event" with EventType EXIT, the geofence, device, position and both
    resource ARNs, which a default-bus rule routes to its queue target.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    geo = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = {"sim2real": CHECK}

    queue = ctx.unique_name("sim2real-xsvc-geoexit-")
    url = sqs.create_queue(QueueName=queue, tags=label)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    collection = ctx.unique_name("sim2real-xsvc-geoexit-gc-")
    collection_arn = geo.create_geofence_collection(CollectionName=collection, Tags=label)[
        "CollectionArn"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: geo.delete_geofence_collection(CollectionName=collection),
            "ResourceNotFoundException",
        )
    )
    tracker = ctx.unique_name("sim2real-xsvc-geoexit-tr-")
    tracker_arn = geo.create_tracker(TrackerName=tracker, Tags=label)["TrackerArn"]
    ctx.on_cleanup(
        _teardown(lambda: geo.delete_tracker(TrackerName=tracker), "ResourceNotFoundException")
    )
    geo.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=collection_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: geo.disassociate_tracker_consumer(TrackerName=tracker, ConsumerArn=collection_arn),
            "ResourceNotFoundException",
        )
    )
    fence = "loading-bay"
    geo.put_geofence(
        CollectionName=collection,
        GeofenceId=fence,
        Geometry={"Polygon": [_RING]},
        GeofenceProperties={"Zone": "bay-7"},
    )

    rule = ctx.unique_name("sim2real-xsvc-geoexit-rule-")
    pattern = {
        "source": ["aws.geo", _MARKER],
        "detail-type": ["Location Geofence Event"],
        "resources": [tracker_arn],
    }
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "sqs:SendMessage",
                    "Resource": queue_arn,
                    "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
                }],
            })
        },
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "geo-queue", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: events.remove_targets(Rule=rule, Ids=["geo-queue"]), "ResourceNotFoundException"
        )
    )

    _prime(events, sqs, url, [tracker_arn], "Location Geofence Event", {"EventType": "READY"})

    seen: dict = {}
    device = _settle(
        geo, {tracker: tracker_arn}, _INSIDE, "courier",
        lambda: _drain(sqs, url, seen), lambda: list(seen.values()),
    )[tracker]

    left = geo.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{
            "DeviceId": device,
            "SampleTime": _stamp(0),
            "Position": _OUTSIDE,
            "PositionProperties": {"Shift": "night"},
        }],
    )
    assert left["Errors"] == [], f"the outside update was refused: {left['Errors']!r}"
    exit_event = _await_event(sqs, url, seen, "EXIT", 180)

    assert exit_event["source"] == "aws.geo", f"source was {exit_event['source']!r}"
    assert exit_event["detail-type"] == "Location Geofence Event", (
        f"detail-type was {exit_event['detail-type']!r}"
    )
    assert exit_event["account"] == ctx.account, "the event names an account other than the caller"
    assert exit_event["region"] == ctx.region, f"region was {exit_event['region']!r}"
    assert set(exit_event["resources"]) == {collection_arn, tracker_arn}, (
        f"resources were {len(exit_event['resources'])} ARN(s), expected the collection and tracker"
    )
    detail = exit_event["detail"]
    assert detail["GeofenceId"] == fence, f"GeofenceId was {detail['GeofenceId']!r}"
    assert detail["DeviceId"] == device, f"DeviceId was {detail['DeviceId']!r}"
    assert detail["Position"] == _OUTSIDE, (
        f"EXIT Position was {detail['Position']!r}, expected the outside position {_OUTSIDE!r}"
    )
    assert detail.get("GeofenceProperties") == {"Zone": "bay-7"}, (
        f"GeofenceProperties were {detail.get('GeofenceProperties')!r}"
    )
    assert detail.get("PositionProperties") == {"Shift": "night"}, (
        f"PositionProperties were {detail.get('PositionProperties')!r}"
    )
    kinds = sorted({e["detail"]["EventType"] for e in seen.values()})
    assert kinds == ["ENTER", "EXIT"], f"event types delivered were {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
