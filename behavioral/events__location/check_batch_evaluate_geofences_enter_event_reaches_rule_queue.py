"""batch-evaluate-geofences-enter-event-reaches-rule-queue."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluate-geofences-enter-event-reaches-rule-queue"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# A counter-clockwise square; the first sample lies south of it, the second at its centre.
_SQUARE = [[10.0, 50.0], [10.02, 50.0], [10.02, 50.02], [10.0, 50.02], [10.0, 50.0]]
_SOUTH = [10.01, 49.9]
_CENTRE = [10.01, 50.01]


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


def _wired_queue(ctx, events, sqs, pattern: dict) -> str:
    """A default-bus rule matching ``pattern``, targeting a queue that admits only that rule."""
    rule = ctx.unique_name("sim2real-xsvc-evalrule-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-evalq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    })
    added = events.put_targets(Rule=rule, Targets=[{"Id": "evalq", "Arn": arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["evalq"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"
    return url


def _drain_until(sqs, url: str, by_id: dict, done, *, budget_s: float) -> bool:
    """Read distinct envelopes from ``url`` into ``by_id`` until ``done(by_id)``; False on timeout."""
    deadline = time.monotonic() + budget_s
    while not done(by_id):
        if time.monotonic() > deadline:
            return False
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            body = json.loads(msg["Body"])
            by_id[body["id"]] = body
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return True


def _for_device(by_id: dict, device: str) -> list:
    return [e for e in by_id.values() if e["detail"].get("DeviceId") == device]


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
    """Evaluating a device that moves into a geofence with BatchEvaluateGeofences, with no tracker,
    emits an ENTER geofence event that a rule on the collection ARN routes to its queue.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_BatchEvaluateGeofences.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    collection = ctx.unique_name("sim2real-xsvc-evalgfc-")
    coll_arn = loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": CHECK}
    )["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    expected_arn = (f"arn:aws:geo:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                    f"geofence-collection/{re.escape(collection)}")
    assert re.fullmatch(expected_arn, coll_arn), (
        "CollectionArn is not a geo geofence-collection ARN in this account and Region naming it"
    )
    url = _wired_queue(ctx, events, sqs, {
        "source": ["aws.geo"],
        "detail-type": ["Location Geofence Event"],
        "resources": [coll_arn],
    })
    loc.put_geofence(CollectionName=collection, GeofenceId="field-a",
                     Geometry={"Polygon": [_SQUARE]})
    _until_indexed(loc, collection, "field-a")

    # A new rule can take a moment to start matching, so each attempt evaluates a new device
    # moving in from the south, and the first device whose ENTER arrives is the one graded.
    by_id: dict = {}
    device = None
    latency = 0.0
    for _ in range(6):
        candidate = ctx.unique_name("drone-")
        t0 = datetime.now(timezone.utc)
        for step, where in enumerate((_SOUTH, _CENTRE)):
            res = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[{
                "DeviceId": candidate, "SampleTime": t0 + timedelta(seconds=2 * step),
                "Position": where,
            }])
            # AWS leaves Errors out of a fully accepted batch.
            refused = res.get("Errors", [])
            assert refused == [], f"evaluating {where!r} was refused: {refused!r}"
        sent_at = time.monotonic()
        if _drain_until(sqs, url, by_id, lambda b, c=candidate: _for_device(b, c), budget_s=30.0):
            device = candidate
            latency = time.monotonic() - sent_at
            break
    assert device is not None, f"no event arrived after 6 moves; the queue held {len(by_id)} event(s)"
    # A further event for the device would follow the first by about the delivery latency just
    # measured, so the queue is read for three times that before exactly one ENTER is graded.
    window = min(max(3 * latency, 6.0), 90.0)
    _drain_until(sqs, url, by_id, lambda b: False, budget_s=window)
    mine = _for_device(by_id, device)
    enters = [e for e in mine if e["detail"].get("EventType") == "ENTER"]
    assert len(enters) == 1, f"expected one ENTER event for the device, got {mine!r}"
    env = enters[0]
    assert env["source"] == "aws.geo", f"source was {env['source']!r}"
    assert env["detail-type"] == "Location Geofence Event", f"detail-type was {env['detail-type']!r}"
    assert env["resources"] == [coll_arn], (
        f"resources held {len(env['resources'])} ARN(s), collection present {coll_arn in env['resources']}"
    )
    detail = env["detail"]
    assert detail["GeofenceId"] == "field-a", f"GeofenceId was {detail.get('GeofenceId')!r}"
    assert detail["DeviceId"] == device, "the event named another device"
    assert detail["Position"] == _CENTRE, f"Position was {detail.get('Position')!r}"
    others = [e["detail"].get("EventType") for e in mine if e is not env]
    assert others == [], f"the move also produced {others!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
