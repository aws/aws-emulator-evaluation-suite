"""device-position-update-event-names-only-the-tracker."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-position-update-event-names-only-the-tracker"
GROUP = "position-events"
SERVICES = ["events", "location"]

_SPOT = [-73.9857, 40.7484]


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


def _rule_queue(ctx, events, sqs, pattern: dict) -> str:
    """An enabled default-bus rule for ``pattern`` delivering to a fresh queue; returns its URL."""
    rule = ctx.unique_name("sim2real-xsvc-posrule-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-posq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": q_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    res = events.put_targets(Rule=rule, Targets=[{"Id": "posq", "Arn": q_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["posq"]),
                             "ResourceNotFoundException"))
    assert res["FailedEntryCount"] == 0, f"PutTargets refused the queue: {res['FailedEntries']!r}"
    return url


def _next_event(sqs, url: str, *, budget_s: float) -> dict | None:
    """The next event envelope the queue receives within ``budget_s``, or None."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=2)
        for msg in resp.get("Messages", []):
            return json.loads(msg["Body"])
    return None


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With EventBridge enabled on a tracker, a stored position update emits an UPDATE device
    position event whose resources list holds the tracker ARN alone and whose detail echoes the update.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    tracker = ctx.unique_name("sim2real-xsvc-postrk-")
    trk_arn = loc.create_tracker(
        TrackerName=tracker, EventBridgeEnabled=True, Tags={"sim2real": CHECK}
    )["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: loc.delete_tracker(TrackerName=tracker),
                             "ResourceNotFoundException"))
    expected_arn = (f"arn:aws:geo:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                    f"tracker/{re.escape(tracker)}")
    assert re.fullmatch(expected_arn, trk_arn), (
        "TrackerArn is not a geo tracker ARN in this account and Region naming the tracker"
    )
    described = loc.describe_tracker(TrackerName=tracker)
    assert described["EventBridgeEnabled"] is True, (
        f"DescribeTracker reported EventBridgeEnabled={described.get('EventBridgeEnabled')!r}"
    )

    url = _rule_queue(ctx, events, sqs, {
        "source": ["aws.geo"],
        "detail-type": ["Location Device Position Event"],
        "detail": {"TrackerName": [tracker]},
    })

    # A new rule can take a moment to start matching, so each attempt reports a new device;
    # the first event delivered is graded against the sample its device sent.
    sent: dict = {}
    env = None
    for _ in range(6):
        device = ctx.unique_name("scooter-")
        sent[device] = datetime.now(timezone.utc).replace(microsecond=0)
        out = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
            "DeviceId": device, "SampleTime": sent[device], "Position": _SPOT,
            "Accuracy": {"Horizontal": 12.5}, "PositionProperties": {"fleet": "north"},
        }])
        assert out["Errors"] == [], f"the update was refused: {out['Errors']!r}"
        env = _next_event(sqs, url, budget_s=30.0)
        if env is not None:
            break
    assert env is not None, f"no position event reached the rule's queue after {len(sent)} updates"
    assert env["source"] == "aws.geo", f"source was {env['source']!r}"
    assert env["detail-type"] == "Location Device Position Event", (
        f"detail-type was {env['detail-type']!r}"
    )
    assert env["account"] == ctx.account, "the event envelope named another account"
    assert env["region"] == ctx.region, f"the event envelope named Region {env['region']!r}"
    assert env["resources"] == [trk_arn], (
        f"resources held {len(env['resources'])} ARN(s), tracker present {trk_arn in env['resources']}"
    )
    detail = env["detail"]
    assert detail["EventType"] == "UPDATE", f"EventType was {detail.get('EventType')!r}"
    assert detail["TrackerName"] == tracker, "the event named another tracker"
    device = detail["DeviceId"]
    assert device in sent, "the event named a device this check never reported"
    assert detail["Position"] == _SPOT, f"Position was {detail['Position']!r}, expected {_SPOT!r}"
    assert detail["Accuracy"] == {"Horizontal": 12.5}, f"Accuracy was {detail.get('Accuracy')!r}"
    assert detail["PositionProperties"] == {"fleet": "north"}, (
        f"PositionProperties were {detail.get('PositionProperties')!r}"
    )
    sampled = datetime.fromisoformat(detail["SampleTime"].replace("Z", "+00:00"))
    assert sampled == sent[device], (
        f"SampleTime was {detail['SampleTime']!r}, expected {sent[device].isoformat()!r}"
    )

    stored = loc.get_device_position(TrackerName=tracker, DeviceId=device)
    assert stored["Position"] == _SPOT, f"the stored position was {stored['Position']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
