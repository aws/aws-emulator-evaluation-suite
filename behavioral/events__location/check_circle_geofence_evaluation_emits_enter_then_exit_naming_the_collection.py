"""circle-geofence-evaluation-emits-enter-then-exit-naming-the-collection."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "circle-geofence-evaluation-emits-enter-then-exit-naming-the-collection"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# A 1 km circle; the near point is about 55 m from its centre, the far one about 7.9 km east.
_CENTRE = [10.0, 45.0]
_RADIUS_M = 1000.0
_NEAR = [10.0, 45.0005]
_FAR = [10.1, 45.0]
# Custom source the rule also accepts, so a test event can show the route is live.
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
        QueueName=ctx.unique_name("sim2real-xsvc-circleq-"),
        Attributes={"VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-circle-rule-")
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
    out = events.put_targets(Rule=rule, Targets=[{"Id": "circle-q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["circle-q"]),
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


def _wait_event(sqs, url: str, box: dict, device: str, kind: str, budget_s: float) -> dict:
    """Poll the queue until an aws.geo event of ``kind`` for ``device`` is in ``box``."""
    deadline = time.monotonic() + budget_s
    while True:
        _pull(sqs, url, box)
        hits = [e for e in box.values() if e["source"] == "aws.geo"
                and e["detail"].get("DeviceId") == device and e["detail"].get("EventType") == kind]
        if hits:
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no {kind} event for the device within {budget_s}s; "
                                 f"{len(box)} event(s) received")
        time.sleep(1)


def _evaluate(loc, collection: str, device: str, position: list, when: datetime) -> None:
    out = loc.batch_evaluate_geofences(CollectionName=collection, DevicePositionUpdates=[
        {"DeviceId": device, "Position": position, "SampleTime": when}])
    assert out.get("Errors", []) == [], f"the evaluation of {position!r} was refused: {out.get('Errors')!r}"


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60))


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A device evaluated into and then out of a Circle geofence emits ENTER and then EXIT geofence
    events whose resources hold only the collection ARN and whose detail echoes each position.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    collection = ctx.unique_name("sim2real-xsvc-circle-gc-")
    collection_arn = loc.create_geofence_collection(
        CollectionName=collection, Tags={"sim2real": CHECK})["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_geofence_collection(CollectionName=collection),
                             "ResourceNotFoundException"))
    loc.put_geofence(CollectionName=collection, GeofenceId="ring-road",
                     Geometry={"Circle": {"Center": _CENTRE, "Radius": _RADIUS_M}},
                     GeofenceProperties={"Kind": "circle"})
    deadline = time.monotonic() + 120
    while (status := loc.get_geofence(CollectionName=collection,
                                      GeofenceId="ring-road")["Status"]) != "ACTIVE":
        assert status != "FAILED" and time.monotonic() < deadline, f"geofence status {status!r}"
        time.sleep(1)

    url = _route_to_queue(ctx, events, sqs, collection_arn)
    box: dict = {}
    device = ctx.unique_name("cart-")
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=30)
    _evaluate(loc, collection, device, _FAR, start)
    entered_at = start + timedelta(seconds=10, milliseconds=250)
    _evaluate(loc, collection, device, _NEAR, entered_at)
    enter = _wait_event(sqs, url, box, device, "ENTER", _budget(ctx, 90))
    left_at = start + timedelta(seconds=20, milliseconds=500)
    _evaluate(loc, collection, device, _FAR, left_at)
    leave = _wait_event(sqs, url, box, device, "EXIT", _budget(ctx, 90))

    for kind, event, position, when in (("ENTER", enter, _NEAR, entered_at),
                                        ("EXIT", leave, _FAR, left_at)):
        assert event["detail-type"] == "Location Geofence Event", (
            f"{kind} detail-type was {event['detail-type']!r}")
        assert event["resources"] == [collection_arn], (
            f"{kind} resources held {len(event['resources'])} ARN(s); collection present "
            f"{collection_arn in event['resources']}")
        assert event["account"] == ctx.account and event["region"] == ctx.region, (
            f"{kind} event names region {event['region']!r} or another account")
        detail = event["detail"]
        assert detail["GeofenceId"] == "ring-road", f"{kind} GeofenceId was {detail['GeofenceId']!r}"
        assert detail["Position"] == position, f"{kind} Position was {detail['Position']!r}"
        assert detail.get("GeofenceProperties") == {"Kind": "circle"}, (
            f"{kind} GeofenceProperties were {detail.get('GeofenceProperties')!r}")
        stamped = datetime.fromisoformat(detail["SampleTime"].replace("Z", "+00:00"))
        assert stamped == when, f"{kind} SampleTime was {detail['SampleTime']!r}, sent {when!r}"
    far_enters = [e for e in box.values() if e["source"] == "aws.geo"
                  and e["detail"].get("EventType") == "ENTER" and e["detail"]["Position"] == _FAR]
    assert far_enters == [], f"the far position produced ENTER events: {far_enters!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
