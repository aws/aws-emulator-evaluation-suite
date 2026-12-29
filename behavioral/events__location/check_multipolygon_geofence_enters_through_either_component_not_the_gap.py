"""multipolygon-geofence-enters-through-either-component-not-the-gap."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multipolygon-geofence-enters-through-either-component-not-the-gap"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Two separate counter-clockwise squares of one geofence, with open ground between them.
_WEST = [[12.00, 50.00], [12.02, 50.00], [12.02, 50.02], [12.00, 50.02], [12.00, 50.00]]
_EAST = [[12.04, 50.00], [12.06, 50.00], [12.06, 50.02], [12.04, 50.02], [12.04, 50.00]]
_FAR = [12.03, 50.10]
_GAP = [12.03, 50.01]
_IN_EAST = [12.05, 50.01]
_IN_WEST = [12.01, 50.01]
_FENCE = "twin-lots"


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
    queue = ctx.unique_name("sim2real-xsvc-multi-")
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
    rule = ctx.unique_name("sim2real-xsvc-multi-")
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


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A MultiPolygon geofence is entered through any of its component polygons, its second one
    included, while the ground between them stays outside it and raises no event.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_GeofenceGeometry.html
    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    tracker = ctx.unique_name("sim2real-xsvc-multi-")
    tracker_arn = loc.create_tracker(TrackerName=tracker, PositionFiltering="DistanceBased",
                                     Tags={"sim2real": CHECK})["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/{re.escape(tracker)}",
        tracker_arn), "CreateTracker returned a TrackerArn not of the form arn:<partition>:geo:<region>:<account>:tracker/<name>"
    url = _fence_inbox(ctx, events, sqs, tracker_arn)

    collection = ctx.unique_name("sim2real-xsvc-multi-")
    coll_arn = loc.create_geofence_collection(CollectionName=collection,
                                              Tags={"sim2real": CHECK})["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda c=collection: loc.delete_geofence_collection(CollectionName=c),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:geofence-collection/{re.escape(collection)}",
        coll_arn), ("CreateGeofenceCollection returned a CollectionArn not of the form "
                    "arn:<partition>:geo:<region>:<account>:geofence-collection/<name>")
    loc.put_geofence(CollectionName=collection, GeofenceId=_FENCE,
                     Geometry={"MultiPolygon": [[_WEST], [_EAST]]})
    _until_active(loc, collection, _FENCE)
    shape = loc.get_geofence(CollectionName=collection, GeofenceId=_FENCE)["Geometry"]
    assert shape.get("MultiPolygon") == [[_WEST], [_EAST]], f"GetGeofence returned {shape!r}"
    loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=coll_arn)
    ctx.on_cleanup(_teardown(
        lambda t=tracker, c=coll_arn: loc.disassociate_tracker_consumer(TrackerName=t, ConsumerArn=c),
        "ResourceNotFoundException"))

    # Each attempt starts a fresh pair from outside, since a new rule may take a while to match.
    box: dict = {}
    pair = None
    latency = 0.0
    for _ in range(6):
        between, east = ctx.unique_name("multi-gap-"), ctx.unique_name("multi-east-")
        _move(loc, tracker, {between: _FAR, east: _FAR})
        _move(loc, tracker, {between: _GAP, east: _IN_EAST})
        sent = time.monotonic()
        if _await(sqs, url, box, lambda e=east: _for(box, e), 30.0):
            pair, latency = (between, east), time.monotonic() - sent
            break
    assert pair is not None, f"no ENTER arrived for the second component in 6 attempts ({len(box)} event(s))"
    between, east = pair

    _await(sqs, url, box, lambda: False, max(10.0, 3 * latency))
    got = _for(box, east)
    assert [e["detail"]["EventType"] for e in got] == ["ENTER"], (
        f"entering the second component produced {[e['detail']['EventType'] for e in got]!r}")
    assert got[0]["detail"]["GeofenceId"] == _FENCE and got[0]["detail"]["Position"] == _IN_EAST, (
        f"its ENTER named {got[0]['detail'].get('GeofenceId')!r} at {got[0]['detail'].get('Position')!r}")
    stray = [e["detail"]["EventType"] for e in _for(box, between)]
    assert stray == [], f"a device between the two components produced {stray!r}"

    # The device in the gap stepping into the first component enters the same geofence.
    _move(loc, tracker, {between: _IN_WEST})
    arrived = _await(sqs, url, box, lambda: _for(box, between), 60.0)
    later = _for(box, between)
    assert arrived, "no event arrived after the device moved from the gap into the first component"
    assert [e["detail"]["EventType"] for e in later] == ["ENTER"], (
        f"entering the first component produced {[e['detail']['EventType'] for e in later]!r}")
    assert later[0]["detail"]["GeofenceId"] == _FENCE, (
        f"the ENTER named geofence {later[0]['detail']['GeofenceId']!r}")
    assert later[0]["detail"]["Position"] == _IN_WEST, (
        f"the ENTER carried position {later[0]['detail']['Position']!r}")
    assert set(later[0]["resources"]) == {coll_arn, tracker_arn}, (
        f"the ENTER listed {len(later[0]['resources'])} resource ARN(s), not the collection and tracker")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
