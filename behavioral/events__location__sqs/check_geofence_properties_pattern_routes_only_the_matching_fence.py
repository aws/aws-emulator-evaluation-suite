"""geofence-properties-pattern-routes-only-the-matching-fence."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "geofence-properties-pattern-routes-only-the-matching-fence"
GROUP = "geofence-events"
SERVICES = ["events", "location", "sqs"]

# A custom source the rules also match, used only to prove the wiring is live.
_MARKER = "com.example.readiness"

# Two overlapping squares, both counter-clockwise; the point lies inside both.
_DOCK = [[5.0, 45.0], [5.2, 45.0], [5.2, 45.2], [5.0, 45.2], [5.0, 45.0]]
_YARD = [[5.1, 45.1], [5.3, 45.1], [5.3, 45.3], [5.1, 45.3], [5.1, 45.1]]
_BOTH = [5.15, 45.15]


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


def _queue(ctx, sqs, prefix: str, label: dict) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags=label)["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, pattern: dict, url: str, queue_arn: str, prefix: str) -> None:
    """A default-bus rule with ``pattern`` whose only target is the queue, which admits only it."""
    rule = ctx.unique_name(prefix)
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }],
        })},
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["sink"]), "ResourceNotFoundException")
    )


def _take(sqs, url: str, into: list) -> None:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        if json.loads(msg["Body"])["source"] != "aws.geo":
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            continue
        into.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _fences(seen: list) -> set:
    return {e["detail"]["GeofenceId"] for e in seen}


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


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A rule matching detail.GeofenceProperties receives the ENTER of only the fence whose
    properties match, while an unfiltered twin rule receives the ENTER of both overlapping fences.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    geo = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = {"sim2real": CHECK}

    all_url, all_arn = _queue(ctx, sqs, "sim2real-xsvc-geoprop-all-", label)
    dock_url, dock_arn = _queue(ctx, sqs, "sim2real-xsvc-geoprop-dock-", label)

    collection = ctx.unique_name("sim2real-xsvc-geoprop-gc-")
    collection_arn = geo.create_geofence_collection(CollectionName=collection, Tags=label)[
        "CollectionArn"
    ]
    ctx.on_cleanup(
        _teardown(lambda: geo.delete_geofence_collection(CollectionName=collection),
                  "ResourceNotFoundException")
    )
    tracker = ctx.unique_name("sim2real-xsvc-geoprop-tr-")
    tracker_arn = geo.create_tracker(TrackerName=tracker, Tags=label)["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: geo.delete_tracker(TrackerName=tracker), "ResourceNotFoundException"))
    geo.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=collection_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: geo.disassociate_tracker_consumer(TrackerName=tracker, ConsumerArn=collection_arn),
            "ResourceNotFoundException",
        )
    )
    batch = geo.batch_put_geofence(
        CollectionName=collection,
        Entries=[
            {"GeofenceId": "dock-a", "Geometry": {"Polygon": [_DOCK]},
             "GeofenceProperties": {"Zone": "dock"}},
            {"GeofenceId": "yard-b", "Geometry": {"Polygon": [_YARD]},
             "GeofenceProperties": {"Zone": "yard"}},
        ],
    )
    assert batch["Errors"] == [], f"BatchPutGeofence refused entries: {batch['Errors']!r}"

    base = {"source": ["aws.geo", _MARKER], "detail-type": ["Location Geofence Event"],
            "resources": [tracker_arn]}
    _route(ctx, events, sqs, base, all_url, all_arn, "sim2real-xsvc-geoprop-all-")
    filtered = dict(base, detail={"EventType": ["ENTER"], "GeofenceProperties": {"Zone": ["dock"]}})
    _route(ctx, events, sqs, filtered, dock_url, dock_arn, "sim2real-xsvc-geoprop-dock-")

    probe = {"EventType": "ENTER", "GeofenceProperties": {"Zone": "dock"}}
    _prime(events, sqs, all_url, [tracker_arn], "Location Geofence Event", probe)
    _prime(events, sqs, dock_url, [tracker_arn], "Location Geofence Event", probe)

    control: list = []
    _settle(geo, {tracker: tracker_arn}, _BOTH, "forklift",
            lambda: _take(sqs, all_url, control), lambda: control)

    # With the path warm, one more device's entry into both fences times the twin's delivery.
    out = geo.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{"DeviceId": "pallet-jack", "SampleTime": datetime.now(timezone.utc)
                  - timedelta(seconds=1), "Position": _BOTH}],
    )
    assert out["Errors"] == [], f"the position update was refused: {out['Errors']!r}"
    start = time.monotonic()
    while _fences([e for e in control if e["detail"]["DeviceId"] == "pallet-jack"]) != {
        "dock-a", "yard-b"
    }:
        if time.monotonic() - start > 180:
            raise AssertionError(f"the unfiltered rule did not get both ENTER events: {control!r}")
        _take(sqs, all_url, control)
    latency = time.monotonic() - start
    assert {e["detail"]["EventType"] for e in control} == {"ENTER"}, (
        f"the unfiltered rule got event types {sorted({e['detail']['EventType'] for e in control})!r}"
    )

    # Hold the filtered queue for three times the twin's delivery latency before judging it.
    matched: list = []
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        _take(sqs, dock_url, matched)
    assert matched, "the GeofenceProperties rule received nothing, not even the matching fence"
    assert _fences(matched) == {"dock-a"}, (
        f"the GeofenceProperties rule received fences {sorted(_fences(matched))!r}, expected dock-a only"
    )
    props = {json.dumps(e["detail"].get("GeofenceProperties"), sort_keys=True) for e in matched}
    assert props == {json.dumps({"Zone": "dock"})}, f"matched events carried properties {props!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
