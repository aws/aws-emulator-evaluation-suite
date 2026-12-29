"""disassociated-collection-stops-raising-events-while-linked-one-continues."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociated-collection-stops-raising-events-while-linked-one-continues"
GROUP = "geofence-events"
SERVICES = ["events", "location"]

# Both collections hold this same counter-clockwise square under the same geofence id.
_SQUARE = [[13.00, 50.00], [13.02, 50.00], [13.02, 50.02], [13.00, 50.02], [13.00, 50.00]]
_FAR = [13.10, 50.01]
_INSIDE = [13.01, 50.01]
_FENCE = "gatehouse"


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
    queue = ctx.unique_name("sim2real-xsvc-unlink-")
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
    rule = ctx.unique_name("sim2real-xsvc-unlink-")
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


def _from(box: dict, device: str, coll_arn: str) -> list:
    """ENTER events for ``device`` raised by the collection ``coll_arn``."""
    return [e for e in _for(box, device)
            if coll_arn in e["resources"] and e["detail"]["EventType"] == "ENTER"]


def _consumers(loc, tracker: str) -> list:
    """Every consumer ARN linked to ``tracker``, across pages."""
    arns, token = [], None
    while True:
        page = loc.list_tracker_consumers(TrackerName=tracker, **({"NextToken": token} if token else {}))
        arns.extend(page["ConsumerArns"])
        token = page.get("NextToken")
        if not token:
            return arns


def _cross(ctx, loc, tracker: str) -> str:
    """A fresh device moved from outside the square into it; returns its id."""
    device = ctx.unique_name("unlink-dev-")
    _move(loc, tracker, {device: _FAR})
    _move(loc, tracker, {device: _INSIDE})
    return device


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane",
      "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a geofence collection is disassociated from a tracker, a crossing raises no event from
    it while a still-linked collection's ENTER arrives; associating it again restores its events.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_DisassociateTrackerConsumer.html
    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    tracker = ctx.unique_name("sim2real-xsvc-unlink-")
    tracker_arn = loc.create_tracker(TrackerName=tracker, PositionFiltering="DistanceBased",
                                     Tags={"sim2real": CHECK})["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda t=tracker: loc.delete_tracker(TrackerName=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/{re.escape(tracker)}",
        tracker_arn), "CreateTracker returned a TrackerArn not of the form arn:<partition>:geo:<region>:<account>:tracker/<name>"
    url = _fence_inbox(ctx, events, sqs, tracker_arn)

    arns = {}
    for role in ("kept", "dropped"):
        name = ctx.unique_name(f"sim2real-xsvc-unlink-{role}-")
        arn = loc.create_geofence_collection(CollectionName=name,
                                             Tags={"sim2real": CHECK})["CollectionArn"]
        ctx.on_cleanup(_teardown(lambda c=name: loc.delete_geofence_collection(CollectionName=c),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(
            rf"arn:[^:]+:geo:{re.escape(ctx.region)}:{ctx.account}:geofence-collection/{re.escape(name)}",
            arn), (f"CreateGeofenceCollection returned a {role} CollectionArn not of the form "
                   "arn:<partition>:geo:<region>:<account>:geofence-collection/<name>")
        loc.put_geofence(CollectionName=name, GeofenceId=_FENCE, Geometry={"Polygon": [_SQUARE]})
        _until_active(loc, name, _FENCE)
        loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=arn)
        ctx.on_cleanup(_teardown(
            lambda t=tracker, c=arn: loc.disassociate_tracker_consumer(TrackerName=t, ConsumerArn=c),
            "ResourceNotFoundException"))
        arns[role] = arn
    kept, dropped = arns["kept"], arns["dropped"]
    assert kept != dropped, "the two geofence collections were given the same CollectionArn"

    # While both are linked, one crossing raises an ENTER from each collection. A new rule may
    # take a while to match, so each attempt uses a fresh device.
    box: dict = {}
    latency = None
    for _ in range(6):
        device = _cross(ctx, loc, tracker)
        sent = time.monotonic()
        if _await(sqs, url, box, lambda d=device: _from(box, d, kept) and _from(box, d, dropped), 30.0):
            latency = time.monotonic() - sent
            break
    assert latency is not None, (
        f"no crossing raised an ENTER from both linked collections in 6 attempts ({len(box)} event(s))")

    loc.disassociate_tracker_consumer(TrackerName=tracker, ConsumerArn=dropped)
    deadline = time.monotonic() + 60
    linked = _consumers(loc, tracker)
    while dropped in linked and time.monotonic() < deadline:
        time.sleep(1)
        linked = _consumers(loc, tracker)
    assert linked == [kept], f"ListTrackerConsumers still lists {len(linked)} consumer(s) after the unlink"

    # The unlink may take a moment to reach evaluation, so crossings repeat until one raises the
    # kept collection's ENTER and, over three times that delivery's latency, none from the other.
    quiet = None
    for _ in range(6):
        device = _cross(ctx, loc, tracker)
        sent = time.monotonic()
        assert _await(sqs, url, box, lambda d=device: _from(box, d, kept), 60.0), (
            "the still-linked collection raised no ENTER for a crossing after the other was unlinked")
        _await(sqs, url, box, lambda: False, max(10.0, 3 * (time.monotonic() - sent)))
        if not _from(box, device, dropped):
            quiet = device
            break
    assert quiet is not None, "the unlinked collection kept raising ENTER events for 6 crossings"
    kinds = sorted({(e["detail"]["EventType"], kept in e["resources"]) for e in _for(box, quiet)})
    assert kinds == [("ENTER", True)], f"the crossing after the unlink raised {kinds!r}"

    # Linking the collection again brings its events back.
    loc.associate_tracker_consumer(TrackerName=tracker, ConsumerArn=dropped)
    restored = None
    for _ in range(6):
        device = _cross(ctx, loc, tracker)
        if _await(sqs, url, box, lambda d=device: _from(box, d, dropped), 30.0):
            restored = device
            break
    assert restored is not None, "the re-associated collection raised no ENTER in 6 crossings"
    event = _from(box, restored, dropped)[0]
    assert set(event["resources"]) == {dropped, tracker_arn}, (
        f"the restored ENTER listed {len(event['resources'])} resource ARN(s), not its collection and tracker")
    assert event["detail"]["GeofenceId"] == _FENCE and event["detail"]["Position"] == _INSIDE, (
        f"the restored ENTER named {event['detail'].get('GeofenceId')!r} at {event['detail'].get('Position')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
