"""tracker-geofence-enter-event-reaches-rule-queue."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tracker-geofence-enter-event-reaches-rule-queue"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Counter-clockwise ring around a small block; the probe points sit inside and well east of it.
_RING = [
    [-122.345, 47.595],
    [-122.315, 47.595],
    [-122.315, 47.615],
    [-122.345, 47.615],
    [-122.345, 47.595],
]
_INSIDE = [-122.33, 47.605]
_OUTSIDE = [-122.21, 47.605]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_for_rule(ctx, sqs, rule_arn: str) -> tuple[str, str]:
    """A queue only the given rule may send to; returns (url, arn)."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-geoq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _collect(sqs, url: str, seen: dict, wanted, *, budget_s: float) -> bool:
    """Read envelopes from ``url`` into ``seen`` (by event id) until ``wanted(seen)``; False on timeout."""
    deadline = time.monotonic() + budget_s
    while not wanted(seen):
        if time.monotonic() > deadline:
            return False
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in resp.get("Messages", []):
            env = json.loads(msg["Body"])
            seen[env["id"]] = env
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return True


def _of(seen: dict, device: str, kind: str) -> list:
    return [e for e in seen.values()
            if e["detail"].get("DeviceId") == device and e["detail"].get("EventType") == kind]


def _until_indexed(loc, collection: str, geofence_id: str, *, budget_s: float = 120.0) -> None:
    """Poll GetGeofence until the geofence is ACTIVE, the state in which it is evaluated."""
    deadline = time.monotonic() + budget_s
    while True:
        status = loc.get_geofence(CollectionName=collection, GeofenceId=geofence_id)["Status"]
        if status == "ACTIVE":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"geofence {geofence_id!r} stayed {status!r}, never ACTIVE")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A device that moves into a geofence of a linked collection yields one ENTER geofence event on
    the default bus, routed by a rule to its queue with the geofence, device and both resources.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    collection = ctx.unique_name("sim2real-xsvc-gfc-")
    tracker = ctx.unique_name("sim2real-xsvc-trk-")
    geofence_id = "loading-dock"

    trk_arn = loc.create_tracker(TrackerName=tracker, Tags={"sim2real": CHECK})["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))
    arn_prefix = f"arn:aws:geo:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
    assert re.fullmatch(arn_prefix + "tracker/" + re.escape(tracker), trk_arn), (
        "TrackerArn is not a geo tracker ARN in this account and Region naming the tracker"
    )

    rule = ctx.unique_name("sim2real-xsvc-geo-enter-")
    pattern = {
        "source": ["aws.geo"],
        "detail-type": ["Location Geofence Event"],
        "resources": [trk_arn],
    }
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url, q_arn = _queue_for_rule(ctx, sqs, rule_arn)
    put = events.put_targets(Rule=rule, Targets=[{"Id": "geoq", "Arn": q_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["geoq"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    # Indexing the geofence also gives the new rule time to start matching.
    coll_arn = loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": CHECK}
    )["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    assert re.fullmatch(arn_prefix + "geofence-collection/" + re.escape(collection), coll_arn), (
        "CollectionArn is not a geo geofence-collection ARN in this account and Region naming it"
    )
    loc.put_geofence(
        CollectionName=collection, GeofenceId=geofence_id,
        Geometry={"Polygon": [_RING]}, GeofenceProperties={"zone": "dock-7"},
    )
    _until_indexed(loc, collection, geofence_id)

    loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=coll_arn)
    ctx.on_cleanup(_teardown(
        lambda: loc.disassociate_tracker_consumer(TrackerName=tracker, ConsumerArn=coll_arn),
        "ResourceNotFoundException"))

    # A new rule can take a moment to start matching, so each attempt moves a new device in
    # from outside, and the first device whose ENTER arrives is the one graded.
    seen: dict = {}
    device = None
    latency = 0.0
    for _ in range(6):
        candidate = ctx.unique_name("courier-")
        start = datetime.now(timezone.utc)
        for offset, position in ((0, _OUTSIDE), (2, _INSIDE)):
            out = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
                "DeviceId": candidate, "SampleTime": start + timedelta(seconds=offset),
                "Position": position, "PositionProperties": {"vehicle": "van"},
            }])
            assert out["Errors"] == [], f"the update at {position!r} was refused: {out['Errors']!r}"
        sent_at = time.monotonic()
        if _collect(sqs, url, seen, lambda s, c=candidate: _of(s, c, "ENTER"), budget_s=30.0):
            device = candidate
            latency = time.monotonic() - sent_at
            break
    assert device is not None, f"no ENTER event arrived after 6 moves; the queue held {len(seen)} event(s)"
    # Any further event for the device would follow the ENTER by about the delivery latency just
    # measured, so the queue is read for three times that before only one ENTER and no EXIT is graded.
    window = min(max(3 * latency, 6.0), 90.0)
    _collect(sqs, url, seen, lambda s: False, budget_s=window)
    enters = _of(seen, device, "ENTER")
    assert len(enters) == 1, f"expected one ENTER event for the device, got {len(enters)}: {enters!r}"
    env = enters[0]
    assert env["source"] == "aws.geo", f"source was {env['source']!r}"
    assert env["detail-type"] == "Location Geofence Event", f"detail-type was {env['detail-type']!r}"
    assert env["account"] == ctx.account and env["region"] == ctx.region, (
        f"envelope account/region match: {env['account'] == ctx.account}/{env['region']!r}"
    )
    assert sorted(env["resources"]) == sorted([coll_arn, trk_arn]), (
        f"resources held {len(env['resources'])} ARN(s); collection present "
        f"{coll_arn in env['resources']}, tracker present {trk_arn in env['resources']}"
    )
    detail = env["detail"]
    assert detail["GeofenceId"] == geofence_id, f"GeofenceId was {detail['GeofenceId']!r}"
    assert detail["DeviceId"] == device, "the event named another device"
    assert detail["Position"] == _INSIDE, f"Position was {detail['Position']!r}, expected {_INSIDE!r}"
    assert detail["GeofenceProperties"] == {"zone": "dock-7"}, (
        f"GeofenceProperties were {detail.get('GeofenceProperties')!r}"
    )
    assert detail["PositionProperties"] == {"vehicle": "van"}, (
        f"PositionProperties were {detail.get('PositionProperties')!r}"
    )
    others = [e["detail"].get("EventType") for e in seen.values()
              if e["detail"].get("DeviceId") == device and e is not env]
    assert others == [], f"moving into the geofence also produced {others!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
