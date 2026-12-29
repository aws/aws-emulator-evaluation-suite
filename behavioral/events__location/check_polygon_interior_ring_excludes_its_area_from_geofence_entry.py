"""polygon-interior-ring-excludes-its-area-from-geofence-entry."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "polygon-interior-ring-excludes-its-area-from-geofence-entry"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Exterior ring counter-clockwise, interior ring clockwise, as the Polygon member requires.
_OUTER = [[10.00, 50.00], [10.04, 50.00], [10.04, 50.04], [10.00, 50.04], [10.00, 50.00]]
_HOLE = [[10.01, 50.01], [10.01, 50.03], [10.03, 50.03], [10.03, 50.01], [10.01, 50.01]]
_FAR = [10.10, 50.02]
_IN_HOLE = [10.02, 50.02]
_ON_BODY = [10.005, 50.02]
_FENCE = "yard-with-courtyard"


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
    queue = ctx.unique_name("sim2real-xsvc-hole-")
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
    rule = ctx.unique_name("sim2real-xsvc-hole-")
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
    """A device moving into a polygon geofence's interior ring raises no ENTER event, while one
    moving onto the ring's solid part at the same moment does; the first enters once it does too.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointGeofencing_GeofenceGeometry.html
    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    tracker = ctx.unique_name("sim2real-xsvc-hole-")
    tracker_arn = loc.create_tracker(TrackerName=tracker, PositionFiltering="DistanceBased",
                                     Tags={"sim2real": CHECK})["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/{re.escape(tracker)}",
        tracker_arn), "CreateTracker returned a TrackerArn not of the form arn:<partition>:geo:<region>:<account>:tracker/<name>"
    url = _fence_inbox(ctx, events, sqs, tracker_arn)

    collection = ctx.unique_name("sim2real-xsvc-hole-")
    coll_arn = loc.create_geofence_collection(CollectionName=collection,
                                              Tags={"sim2real": CHECK})["CollectionArn"]
    ctx.on_cleanup(_teardown(lambda c=collection: loc.delete_geofence_collection(CollectionName=c),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:geofence-collection/{re.escape(collection)}",
        coll_arn), ("CreateGeofenceCollection returned a CollectionArn not of the form "
                    "arn:<partition>:geo:<region>:<account>:geofence-collection/<name>")
    loc.put_geofence(CollectionName=collection, GeofenceId=_FENCE,
                     Geometry={"Polygon": [_OUTER, _HOLE]})
    _until_active(loc, collection, _FENCE)
    ring = loc.get_geofence(CollectionName=collection, GeofenceId=_FENCE)["Geometry"]["Polygon"]
    assert ring == [_OUTER, _HOLE], f"GetGeofence returned rings {ring!r}"
    loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=coll_arn)
    ctx.on_cleanup(_teardown(
        lambda t=tracker, c=coll_arn: loc.disassociate_tracker_consumer(TrackerName=t, ConsumerArn=c),
        "ResourceNotFoundException"))

    # A new rule may take a while to match, so each attempt starts a fresh pair from outside;
    # the first attempt whose control ENTER arrives is the one graded.
    box: dict = {}
    pair = None
    latency = 0.0
    for _ in range(6):
        probe, control = ctx.unique_name("hole-probe-"), ctx.unique_name("hole-control-")
        _move(loc, tracker, {probe: _FAR, control: _FAR})
        _move(loc, tracker, {probe: _IN_HOLE, control: _ON_BODY})
        sent = time.monotonic()
        if _await(sqs, url, box, lambda c=control: _for(box, c), 30.0):
            pair, latency = (probe, control), time.monotonic() - sent
            break
    assert pair is not None, f"no control ENTER arrived in 6 attempts; the queue held {len(box)} event(s)"
    probe, control = pair

    # The probe's event, had the hole counted as inside, would ride the same trip as the control's.
    _await(sqs, url, box, lambda: False, max(10.0, 3 * latency))
    ctl = _for(box, control)
    assert [e["detail"]["EventType"] for e in ctl] == ["ENTER"], (
        f"the control produced {[e['detail']['EventType'] for e in ctl]!r}")
    assert ctl[0]["detail"]["GeofenceId"] == _FENCE and ctl[0]["detail"]["Position"] == _ON_BODY, (
        f"the control ENTER named {ctl[0]['detail'].get('GeofenceId')!r} at "
        f"{ctl[0]['detail'].get('Position')!r}")
    early = [e["detail"]["EventType"] for e in _for(box, probe)]
    assert early == [], f"a device inside the interior ring produced {early!r}"

    # The same device stepping from the hole onto the ring's body is now inside the geofence.
    _move(loc, tracker, {probe: _ON_BODY})
    arrived = _await(sqs, url, box, lambda: _for(box, probe), 60.0)
    later = _for(box, probe)
    assert arrived, "no event arrived after the device moved from the hole onto the polygon"
    assert [e["detail"]["EventType"] for e in later] == ["ENTER"], (
        f"moving onto the polygon produced {[e['detail']['EventType'] for e in later]!r}")
    detail = later[0]["detail"]
    assert detail["GeofenceId"] == _FENCE, f"the ENTER named geofence {detail['GeofenceId']!r}"
    assert detail["Position"] == _ON_BODY, f"the ENTER carried position {detail['Position']!r}"
    assert set(later[0]["resources"]) == {coll_arn, tracker_arn}, (
        f"the ENTER listed {len(later[0]['resources'])} resource ARN(s), not the collection and tracker")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
