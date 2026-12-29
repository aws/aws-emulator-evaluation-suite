"""distance-based-tracker-sends-no-update-event-for-ignored-move."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distance-based-tracker-sends-no-update-event-for-ignored-move"
GROUP = "eventing"
SERVICES = ["events", "location"]

# About 11 m and 220 m north of the origin: under and well over the 30 m DistanceBased radius.
_ORIGIN = [-122.6765, 45.5231]
_NUDGE = [-122.6765, 45.5232]
_FAR = [-122.6765, 45.5251]


def _gone_ok(undo, *codes: str):
    """Wrap ``undo`` so a not-found answer counts as deleted and any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return call


def _drain(sqs, url: str, into: dict) -> None:
    """Move every envelope one receive returns into ``into`` (keyed by event id), deleting each."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in got.get("Messages", []):
        env = json.loads(msg["Body"])
        into[env["id"]] = env
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _for_device(seen: dict, device: str) -> list:
    return [e for e in seen.values() if e["detail"].get("DeviceId") == device]


def _report(loc, tracker: str, device: str, position: list, at: datetime) -> None:
    out = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
        "DeviceId": device, "SampleTime": at, "Position": position,
    }])
    assert out["Errors"] == [], f"the update at {position!r} was refused: {out['Errors']!r}"


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A DistanceBased tracker with EventBridge enabled sends UPDATE events only for the positions it
    keeps: a move under 30 m emits none and is not stored, while a later long move emits one.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc, events, sqs = ctx.client("location"), ctx.client("events"), ctx.client("sqs")
    label = {"sim2real": CHECK}

    tracker = ctx.unique_name("sim2real-xsvc-dist")
    made = loc.create_tracker(TrackerName=tracker, PositionFiltering="DistanceBased",
                              EventBridgeEnabled=True, Tags=label)
    ctx.on_cleanup(_gone_ok(lambda: loc.delete_tracker(TrackerName=tracker),
                            "ResourceNotFoundException"))
    trk_arn = made["TrackerArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/"
                        rf"{re.escape(tracker)}", trk_arn), f"tracker ARN has an unexpected form: {trk_arn!r}"
    shown = loc.describe_tracker(TrackerName=tracker)
    assert (shown["PositionFiltering"], shown["EventBridgeEnabled"]) == ("DistanceBased", True), (
        f"the tracker describes as {shown['PositionFiltering']!r}, {shown['EventBridgeEnabled']!r}"
    )

    queue = ctx.unique_name("sim2real-xsvc-dist")
    url = sqs.create_queue(QueueName=queue, tags=label)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"queue URL has an unexpected form: {url!r}"
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}",
                        q_arn), f"queue ARN has an unexpected form: {q_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-dist")
    rule_arn = events.put_rule(Name=rule, Tags=[{"Key": "sim2real", "Value": CHECK}], EventPattern=json.dumps({
        "source": ["aws.geo"],
        "detail-type": ["Location Device Position Event"],
        "detail": {"TrackerName": [tracker]},
    }))["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:events:{re.escape(ctx.region)}:{ctx.account}:rule/{re.escape(rule)}",
                        rule_arn), f"rule ARN has an unexpected form: {rule_arn!r}"
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": q_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    wired = events.put_targets(Rule=rule, Targets=[{"Id": "sink", "Arn": q_arn}])
    ctx.on_cleanup(_gone_ok(lambda: events.remove_targets(Rule=rule, Ids=["sink"]),
                            "ResourceNotFoundException"))
    assert wired["FailedEntryCount"] == 0, f"PutTargets refused the queue: {wired['FailedEntries']!r}"

    # A new rule may take a while to start matching: report fresh devices at the origin until one
    # first-sample UPDATE event arrives. Each device is new, so filtering never drops these.
    seen: dict = {}
    first = None
    left = ctx.time_left()
    left = 600.0 if left is None else left
    warm_by = time.monotonic() + max(30.0, min(240.0, left - 200.0))
    sent_at = 0.0
    while first is None:
        assert time.monotonic() < warm_by, f"no UPDATE event arrived; the queue held {len(seen)} event(s)"
        device = ctx.unique_name("bike-")
        sent_at = time.monotonic()
        _report(loc, tracker, device, _ORIGIN, datetime.now(timezone.utc) - timedelta(seconds=30))
        until = time.monotonic() + 20.0
        while first is None and time.monotonic() < until:
            _drain(sqs, url, seen)
            mine = _for_device(seen, device)
            first = mine[0] if mine else None
    latency = time.monotonic() - sent_at
    assert first["detail"]["Position"] == _ORIGIN, f"the first UPDATE carried {first['detail']['Position']!r}"
    assert first["resources"] == [trk_arn], f"the UPDATE named {len(first['resources'])} resource(s)"

    # The same device moves about 11 m (ignored), then about 220 m (kept). The pause keeps the two
    # updates in order without relying on how one batch is sequenced.
    base = datetime.now(timezone.utc) - timedelta(seconds=20)
    _report(loc, tracker, device, _NUDGE, base)
    nudged_at = time.monotonic()
    time.sleep(3)  # fixed-wait: orders the two updates; it is not the absence window
    _report(loc, tracker, device, _FAR, base + timedelta(seconds=10))

    window_end = nudged_at + max(10.0, 3.0 * latency)
    far_seen = False
    give_up = time.monotonic() + 120.0
    while not far_seen or time.monotonic() < window_end:
        assert time.monotonic() < give_up, (
            f"the 220 m move's UPDATE never arrived; device events were {_for_device(seen, device)!r}"
        )
        _drain(sqs, url, seen)
        far_seen = any(e["detail"]["Position"] == _FAR for e in _for_device(seen, device))

    positions = [e["detail"]["Position"] for e in _for_device(seen, device)]
    nudged = [p for p in positions if p == _NUDGE]
    assert nudged == [], f"the 11 m move produced {len(nudged)} UPDATE event(s); positions {positions!r}"
    assert {tuple(p) for p in positions} == {tuple(_ORIGIN), tuple(_FAR)}, (
        f"the device's UPDATE events carried {positions!r}"
    )

    trail: list = []
    stored_by = time.monotonic() + 60.0
    while [tuple(p) for p in trail] != [tuple(_ORIGIN), tuple(_FAR)]:
        assert time.monotonic() < stored_by, f"the device's stored history is {trail!r}"
        hist = loc.get_device_position_history(TrackerName=tracker, DeviceId=device)
        trail = [p["Position"] for p in hist["DevicePositions"]]
        if [tuple(p) for p in trail] != [tuple(_ORIGIN), tuple(_FAR)]:
            time.sleep(2)
    now = loc.get_device_position(TrackerName=tracker, DeviceId=device)
    assert now["Position"] == _FAR, f"the device's latest position is {now['Position']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
