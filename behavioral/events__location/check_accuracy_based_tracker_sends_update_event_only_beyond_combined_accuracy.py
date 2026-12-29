"""accuracy-based-tracker-sends-update-event-only-beyond-combined-accuracy."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "accuracy-based-tracker-sends-update-event-only-beyond-combined-accuracy"
GROUP = "eventing"
SERVICES = ["events", "location"]

# The second point is about 11 m north of the first.
_START = [2.3522, 48.8566]
_STEP = [2.3522, 48.8567]


def _gone_ok(undo, *codes: str):
    """Wrap ``undo`` so a not-found answer counts as deleted and any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return call


def _collect(sqs, url: str, into: dict) -> None:
    """Add what one receive returns to ``into`` (event id -> envelope) and delete it from the queue."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in got.get("Messages", []):
        env = json.loads(msg["Body"])
        into[env["id"]] = env
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _positions(seen: dict, device: str) -> set:
    return {tuple(e["detail"]["Position"]) for e in seen.values() if e["detail"].get("DeviceId") == device}


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """On an AccuracyBased tracker an 11 m move by a device reporting 20 m accuracy is ignored and
    sends no UPDATE event, while the same move by a device reporting 1 m accuracy is kept and sent.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_WaypointTracking_CreateTracker.html
    """
    loc, events, sqs = ctx.client("location"), ctx.client("events"), ctx.client("sqs")
    label = {"sim2real": CHECK}

    tracker = ctx.unique_name("sim2real-xsvc-acc")
    made = loc.create_tracker(TrackerName=tracker, PositionFiltering="AccuracyBased",
                              EventBridgeEnabled=True, Tags=label)
    ctx.on_cleanup(_gone_ok(lambda: loc.delete_tracker(TrackerName=tracker),
                            "ResourceNotFoundException"))
    trk_arn = made["TrackerArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/"
                        rf"{re.escape(tracker)}", trk_arn), f"tracker ARN has an unexpected form: {trk_arn!r}"

    queue = ctx.unique_name("sim2real-xsvc-acc")
    url = sqs.create_queue(QueueName=queue, tags=label)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"queue URL has an unexpected form: {url!r}"
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}",
                        q_arn), f"queue ARN has an unexpected form: {q_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-acc")
    rule_arn = events.put_rule(Name=rule, Tags=[{"Key": "sim2real", "Value": CHECK}], EventPattern=json.dumps({
        "source": ["aws.geo"],
        "detail-type": ["Location Device Position Event"],
        "detail": {"TrackerName": [tracker], "EventType": ["UPDATE"]},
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

    # Until the new rule matches, start fresh device pairs at the first point; a pair is used once
    # both first-sample UPDATE events have arrived.
    seen: dict = {}
    left = ctx.time_left()
    left = 600.0 if left is None else left
    warm_by = time.monotonic() + max(30.0, min(240.0, left - 200.0))
    pair = None
    while pair is None:
        assert time.monotonic() < warm_by, f"no first-sample UPDATE pair arrived; the queue held {len(seen)}"
        coarse, fine = ctx.unique_name("coarse-"), ctx.unique_name("fine-")
        out = loc.batch_update_device_position(TrackerName=tracker, Updates=[
            {"DeviceId": coarse, "SampleTime": datetime.now(timezone.utc) - timedelta(seconds=40),
             "Position": _START, "Accuracy": {"Horizontal": 20.0}},
            {"DeviceId": fine, "SampleTime": datetime.now(timezone.utc) - timedelta(seconds=40),
             "Position": _START, "Accuracy": {"Horizontal": 1.0}},
        ])
        assert out["Errors"] == [], f"a first sample was refused: {out['Errors']!r}"
        sent_at = time.monotonic()
        until = sent_at + 20.0
        while pair is None and time.monotonic() < until:
            _collect(sqs, url, seen)
            if _positions(seen, coarse) and _positions(seen, fine):
                pair = (coarse, fine)
    latency = time.monotonic() - sent_at
    coarse, fine = pair

    # The same 11 m step for both: within 20 m + 20 m for the coarse device, beyond 1 m + 1 m for
    # the fine one.
    step_time = datetime.now(timezone.utc) - timedelta(seconds=20)
    out = loc.batch_update_device_position(TrackerName=tracker, Updates=[
        {"DeviceId": coarse, "SampleTime": step_time, "Position": _STEP, "Accuracy": {"Horizontal": 20.0}},
        {"DeviceId": fine, "SampleTime": step_time, "Position": _STEP, "Accuracy": {"Horizontal": 1.0}},
    ])
    assert out["Errors"] == [], f"a step was refused: {out['Errors']!r}"
    stepped_at = time.monotonic()

    window_end = stepped_at + max(10.0, 3.0 * latency)
    give_up = stepped_at + 120.0
    while tuple(_STEP) not in _positions(seen, fine) or time.monotonic() < window_end:
        assert time.monotonic() < give_up, (
            f"the fine device's step never sent an UPDATE; it sent {sorted(_positions(seen, fine))!r}"
        )
        _collect(sqs, url, seen)

    assert _positions(seen, fine) == {tuple(_START), tuple(_STEP)}, (
        f"the fine device's UPDATE events carried {sorted(_positions(seen, fine))!r}"
    )
    assert _positions(seen, coarse) == {tuple(_START)}, (
        f"the coarse device's ignored step sent UPDATE events at {sorted(_positions(seen, coarse))!r}"
    )

    kept = loc.get_device_position(TrackerName=tracker, DeviceId=fine)
    assert kept["Position"] == _STEP, f"the fine device's stored position is {kept['Position']!r}"
    held = loc.get_device_position(TrackerName=tracker, DeviceId=coarse)
    assert held["Position"] == _START, f"the coarse device's stored position moved to {held['Position']!r}"
    trail: list = []
    listed_by = time.monotonic() + 30.0
    while not trail:
        trail = loc.get_device_position_history(TrackerName=tracker, DeviceId=coarse)["DevicePositions"]
        if not trail:
            assert time.monotonic() < listed_by, "the coarse device's history stayed empty"
            time.sleep(2)
    assert [p["Position"] for p in trail] == [_START], (
        f"the coarse device's history holds {[p['Position'] for p in trail]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
