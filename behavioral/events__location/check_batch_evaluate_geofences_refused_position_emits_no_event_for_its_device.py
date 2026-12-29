"""batch-evaluate-geofences-refused-position-emits-no-event-for-its-device."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluate-geofences-refused-position-emits-no-event-for-its-device"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Counter-clockwise square of about 1.4 km by 2.2 km, one point inside and one 7 km east of it.
_YARD = [[12.0, 50.0], [12.02, 50.0], [12.02, 50.02], [12.0, 50.02], [12.0, 50.0]]
_IN = [12.01, 50.01]
_OUT = [12.1, 50.01]
_BAD_LATITUDE = [12.01, 95.0]
_PROBE_SOURCE = "sim2real.route-check"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pull(sqs, url: str, box: dict) -> None:
    """Move one receive's worth of envelopes from the queue into ``box``, keyed by event id."""
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in resp.get("Messages", []):
        envelope = json.loads(msg["Body"])
        box[envelope["id"]] = envelope
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _route_to_queue(ctx, events, sqs, collection_arn: str) -> str:
    """A default-bus rule on the collection ARN delivering to a new queue, proven live; its URL."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-evalrefq-"),
        Attributes={"VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-evalref-rule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.geo", _PROBE_SOURCE],
                                 "resources": [collection_arn]}),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    out = events.put_targets(Rule=rule, Targets=[{"Id": "evalref-q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["evalref-q"]),
                             "ResourceNotFoundException"))
    assert out["FailedEntryCount"] == 0, f"PutTargets reported {out['FailedEntries']!r}"

    # A new rule and queue policy take effect after a delay; send test events until one lands.
    box: dict = {}
    for _ in range(8):
        token = uuid.uuid4().hex
        sent = events.put_events(Entries=[{
            "Source": _PROBE_SOURCE, "DetailType": "route check",
            "Resources": [collection_arn], "Detail": json.dumps({"token": token}),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents reported {sent['Entries']!r}"
        until = time.monotonic() + 15
        while time.monotonic() < until:
            _pull(sqs, url, box)
            if any(e.get("detail", {}).get("token") == token for e in box.values()):
                return url
    raise AssertionError("no test event reached the queue through the rule in 8 attempts")


def _geo_events(box: dict, device: str) -> list:
    return [e for e in box.values()
            if e["source"] == "aws.geo" and e["detail"].get("DeviceId") == device]


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


def _await(sqs, url: str, box: dict, device: str, kind: str, budget_s: float) -> float:
    """Seconds until an aws.geo ``kind`` event for ``device`` is received; raises at the budget."""
    start = time.monotonic()
    while True:
        _pull(sqs, url, box)
        if any(e["detail"].get("EventType") == kind for e in _geo_events(box, device)):
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"no {kind} event for the device within {budget_s}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A BatchEvaluateGeofences entry refused for an out-of-range latitude emits no geofence event
    for its device while its accepted sibling's ENTER is delivered; the corrected position enters.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchEvaluateGeofences.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    collection = ctx.unique_name("sim2real-xsvc-evalref-gc-")
    collection_arn = loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": CHECK})["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    loc.put_geofence(CollectionName=collection, GeofenceId="yard", Geometry={"Polygon": [_YARD]})
    deadline = time.monotonic() + 120
    while (status := loc.get_geofence(CollectionName=collection,
                                      GeofenceId="yard")["Status"]) != "ACTIVE":
        assert status != "FAILED" and time.monotonic() < deadline, f"geofence status {status!r}"
        time.sleep(1)

    url = _route_to_queue(ctx, events, sqs, collection_arn)
    box: dict = {}
    good, bad = ctx.unique_name("van-ok-"), ctx.unique_name("van-off-")
    t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60)
    outside = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": good, "Position": _OUT, "SampleTime": t0},
        {"DeviceId": bad, "Position": _OUT, "SampleTime": t0},
    ])
    assert outside.get("Errors", []) == [], f"the outside positions were refused: {outside['Errors']!r}"

    moved_at = t0 + timedelta(seconds=10)
    mixed = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": good, "Position": _IN, "SampleTime": moved_at},
        {"DeviceId": bad, "Position": _BAD_LATITUDE, "SampleTime": moved_at},
    ])
    errors = mixed.get("Errors", [])
    assert [e["DeviceId"] for e in errors] == [bad], (
        f"expected one refusal, for the off-range device; got {len(errors)} entry(ies): {errors!r}")
    refusal = errors[0]
    assert (refusal["Error"]["Code"], refusal["Error"]["Message"]) == (
        "ValidationError", "latitude range should be between -90 and 90 degrees"
    ), f"the off-range latitude was refused as {refusal['Error']!r}"
    assert refusal["SampleTime"] == moved_at, (
        f"the refusal carried SampleTime {refusal['SampleTime']!r}, sent {moved_at!r}")

    latency = _await(sqs, url, box, good, "ENTER", _budget(ctx, 90))
    window = max(10.0, 3 * latency)
    held_until = time.monotonic() + window
    while time.monotonic() < held_until:
        _pull(sqs, url, box)
    stray = _geo_events(box, bad)
    assert stray == [], f"the refused device produced {len(stray)} event(s): {stray!r}"
    sibling = [e for e in _geo_events(box, good) if e["detail"]["EventType"] == "ENTER"]
    assert {e["detail"]["GeofenceId"] for e in sibling} == {"yard"}, (
        f"the accepted device entered {sorted({e['detail']['GeofenceId'] for e in sibling})!r}")
    assert all(e["detail"]["Position"] == _IN for e in sibling), (
        f"the accepted ENTER positions were {[e['detail']['Position'] for e in sibling]!r}")

    fixed = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": bad, "Position": _IN, "SampleTime": t0 + timedelta(seconds=20)},
    ])
    assert fixed.get("Errors", []) == [], f"the corrected position was refused: {fixed['Errors']!r}"
    _await(sqs, url, box, bad, "ENTER", _budget(ctx, 90))
    entered = [e for e in _geo_events(box, bad) if e["detail"]["EventType"] == "ENTER"]
    assert {e["detail"]["GeofenceId"] for e in entered} == {"yard"}, (
        f"the corrected device entered {sorted({e['detail']['GeofenceId'] for e in entered})!r}")
    assert all(e["detail"]["Position"] == _IN for e in entered), (
        f"the corrected ENTER positions were {[e['detail']['Position'] for e in entered]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
