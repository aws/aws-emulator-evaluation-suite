"""batch-deleted-geofence-raises-no-event-while-its-sibling-does."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-deleted-geofence-raises-no-event-while-its-sibling-does"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Two counter-clockwise squares in one collection, far enough apart that no point is in both.
_NORTH = [[14.00, 50.10], [14.02, 50.10], [14.02, 50.12], [14.00, 50.12], [14.00, 50.10]]
_SOUTH = [[14.00, 50.00], [14.02, 50.00], [14.02, 50.02], [14.00, 50.02], [14.00, 50.00]]
_FAR = [14.20, 50.06]
_IN_NORTH = [14.01, 50.11]
_IN_SOUTH = [14.01, 50.01]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    A delete failing with one of the resource's own ``not_found`` codes means it is already gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fence_inbox(ctx, events, sqs, tracker_arn: str) -> str:
    """A queue fed by a default-bus rule that matches this tracker's geofence events."""
    queue = ctx.unique_name("sim2real-xsvc-gfdel-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        "CreateQueue returned a QueueUrl not ending in the account and queue name")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", queue_arn), (
        "GetQueueAttributes returned a QueueArn not of the form arn:<partition>:sqs:<region>:<account>:<queue>")
    rule = ctx.unique_name("sim2real-xsvc-gfdel-")
    pattern = {"source": ["aws.geo"], "detail-type": ["Location Geofence Event"],
               "resources": [tracker_arn]}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}", rule_arn), (
        "PutRule returned a RuleArn not of the form arn:<partition>:events:<region>:<account>:rule/<name>")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    added = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["inbox"]),
                             "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"
    return url


def _pull(sqs, url: str, box: dict, wait_s: int) -> None:
    """One long poll; every envelope lands in ``box`` keyed by its event id, so repeats collapse."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    msgs = got.get("Messages", [])
    for m in msgs:
        env = json.loads(m["Body"])
        box[env["id"]] = env
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])


def _for(box: dict, device: str) -> list:
    return [e for e in box.values() if e["detail"].get("DeviceId") == device]


def _await(sqs, url: str, box: dict, cond, budget_s: float) -> bool:
    """Long-poll until ``cond()`` holds; False when ``budget_s`` runs out first."""
    deadline = time.monotonic() + budget_s
    while not cond():
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        _pull(sqs, url, box, int(min(10, max(1, left))))
    return True


def _move(loc, tracker: str, where: dict) -> None:
    """Report each device of ``where`` at its position in one BatchUpdateDevicePosition."""
    now = datetime.now(timezone.utc)
    out = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": d, "SampleTime": now, "Position": p} for d, p in where.items()])
    assert out["Errors"] == [], f"position updates were refused: {out['Errors']!r}"


def _until_active(loc, collection: str, fence: str) -> None:
    """Poll GetGeofence until the geofence is ACTIVE, the status in which it is evaluated."""
    deadline = time.monotonic() + 120
    while True:
        status = loc.get_geofence(CollectionName=collection, GeofenceId=fence)["Status"]
        if status == "ACTIVE":
            return
        assert status != "FAILED" and time.monotonic() < deadline, (
            f"geofence {fence!r} reached {status!r} instead of ACTIVE")
        time.sleep(1)


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _fenced(box: dict, device: str, fence: str) -> list:
    return [e for e in _for(box, device) if e["detail"].get("GeofenceId") == fence]


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A geofence removed by BatchDeleteGeofence stops raising events: a device crossing into its
    area gets none while one entering its sibling does, and putting it back restores its ENTER.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_BatchDeleteGeofence.html
    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    north, south = "north-bay", "south-bay"

    tracker = ctx.unique_name("sim2real-xsvc-gfdel-")
    tracker_arn = loc.create_tracker(TrackerName=tracker, PositionFiltering="DistanceBased",
                                     Tags={"sim2real": CHECK})["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/{re.escape(tracker)}",
        tracker_arn), "CreateTracker returned a TrackerArn not of the form arn:<partition>:geo:<region>:<account>:tracker/<name>"
    url = _fence_inbox(ctx, events, sqs, tracker_arn)

    collection = ctx.unique_name("sim2real-xsvc-gfdel-")
    coll_arn = loc.create_geofence_collection(CollectionName=collection,
                                              Tags={"sim2real": CHECK})["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda c=collection: loc.delete_geofence_collection(CollectionName=c),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:geofence-collection/{re.escape(collection)}",
        coll_arn), ("CreateGeofenceCollection returned a CollectionArn not of the form "
                    "arn:<partition>:geo:<region>:<account>:geofence-collection/<name>")
    put = loc.batch_put_geofence(CollectionName=collection, Entries=[
        {"GeofenceId": north, "Geometry": {"Polygon": [_NORTH]}},
        {"GeofenceId": south, "Geometry": {"Polygon": [_SOUTH]}},
    ])
    assert put["Errors"] == [], f"BatchPutGeofence refused entries: {put['Errors']!r}"
    _until_active(loc, collection, north)
    _until_active(loc, collection, south)
    loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=coll_arn)
    ctx.on_cleanup(_teardown(
        lambda t=tracker, c=coll_arn: loc.disassociate_tracker_consumer(TrackerName=t, ConsumerArn=c),
        "ResourceNotFoundException"))

    # Before the delete the north geofence is evaluated; a new rule may take a while to match,
    # so each attempt uses a fresh device.
    box: dict = {}
    live = False
    for _ in range(6):
        device = ctx.unique_name("gfdel-warm-")
        _move(loc, tracker, {device: _FAR})
        _move(loc, tracker, {device: _IN_NORTH})
        if _await(sqs, url, box, lambda d=device: _fenced(box, d, north), 30.0):
            live = True
            break
    assert live, f"no ENTER for the north geofence arrived in 6 attempts ({len(box)} event(s))"

    gone = loc.batch_delete_geofence(CollectionName=collection, GeofenceIds=[north])
    assert gone["Errors"] == [], f"BatchDeleteGeofence reported errors: {gone['Errors']!r}"
    refused = _error(lambda: loc.get_geofence(CollectionName=collection, GeofenceId=north))
    assert refused == ("ResourceNotFoundException", f"Geofence not found: {north}."), (
        f"GetGeofence of the deleted geofence answered {refused!r}")
    still = loc.get_geofence(CollectionName=collection, GeofenceId=south)["Status"]
    assert still == "ACTIVE", f"the sibling geofence went {still!r} after the delete"

    # The delete may take a moment to reach evaluation, so pairs repeat until the sibling's
    # ENTER arrives and, over three times its latency, nothing for the deleted area.
    quiet = None
    for _ in range(6):
        probe, control = ctx.unique_name("gfdel-probe-"), ctx.unique_name("gfdel-ctl-")
        _move(loc, tracker, {probe: _FAR, control: _FAR})
        _move(loc, tracker, {probe: _IN_NORTH, control: _IN_SOUTH})
        sent = time.monotonic()
        assert _await(sqs, url, box, lambda c=control: _fenced(box, c, south), 60.0), (
            "the sibling geofence raised no ENTER after the delete")
        _await(sqs, url, box, lambda: False, max(10.0, 3 * (time.monotonic() - sent)))
        if not _for(box, probe):
            quiet = probe
            break
    assert quiet is not None, "a device crossing into the deleted geofence kept raising events"

    # Putting the geofence back makes the same area raise ENTER again.
    loc.put_geofence(CollectionName=collection, GeofenceId=north, Geometry={"Polygon": [_NORTH]})
    _until_active(loc, collection, north)
    back = None
    for _ in range(6):
        device = ctx.unique_name("gfdel-back-")
        _move(loc, tracker, {device: _FAR})
        _move(loc, tracker, {device: _IN_NORTH})
        if _await(sqs, url, box, lambda d=device: _fenced(box, d, north), 30.0):
            back = device
            break
    assert back is not None, "the re-put geofence raised no ENTER in 6 crossings"
    event = _fenced(box, back, north)[0]
    assert event["detail"]["EventType"] == "ENTER", f"the restored event was {event['detail']['EventType']!r}"
    assert event["detail"]["Position"] == _IN_NORTH, f"it carried position {event['detail']['Position']!r}"
    assert set(event["resources"]) == {coll_arn, tracker_arn}, (
        f"it listed {len(event['resources'])} resource ARN(s), not the collection and tracker")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
