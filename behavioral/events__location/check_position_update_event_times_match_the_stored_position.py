"""position-update-event-times-match-the-stored-position."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "position-update-event-times-match-the-stored-position"
GROUP = "eventing"
SERVICES = ["events", "location"]

_PIER = [-122.3321, 47.6062]


def _gone_ok(undo, *codes: str):
    """Wrap ``undo`` so a not-found answer counts as deleted and any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return call


def _instant(text: str) -> datetime:
    """An event timestamp (ISO 8601 with a trailing Z) as an aware datetime."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """The UPDATE event for a stored position carries the SampleTime the device sent, equal to the
    stored sample's, and a ReceivedTime that is the service's receipt instant, not the sample's.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc, events, sqs = ctx.client("location"), ctx.client("events"), ctx.client("sqs")
    label = {"sim2real": CHECK}

    tracker = ctx.unique_name("sim2real-xsvc-times")
    made = loc.create_tracker(TrackerName=tracker, EventBridgeEnabled=True, Tags=label)
    ctx.on_cleanup(_gone_ok(lambda: loc.delete_tracker(TrackerName=tracker),
                            "ResourceNotFoundException"))
    trk_arn = made["TrackerArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/"
                        rf"{re.escape(tracker)}", trk_arn), f"tracker ARN has an unexpected form: {trk_arn!r}"

    queue = ctx.unique_name("sim2real-xsvc-times")
    url = sqs.create_queue(QueueName=queue, tags=label)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"queue URL has an unexpected form: {url!r}"
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}",
                        q_arn), f"queue ARN has an unexpected form: {q_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-times")
    rule_arn = events.put_rule(Name=rule, Tags=[{"Key": "sim2real", "Value": CHECK}], EventPattern=json.dumps({
        "source": ["aws.geo"],
        "detail-type": ["Location Device Position Event"],
        "resources": [trk_arn],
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

    # A new rule may take a while to start matching, so each attempt reports a new device whose
    # sample is a minute old; the first event to arrive is graded against what its device stored.
    sampled: dict = {}
    sent_wall: dict = {}
    env = None
    left = ctx.time_left()
    left = 600.0 if left is None else left
    give_up = time.monotonic() + max(30.0, min(240.0, left - 120.0))
    while env is None:
        assert time.monotonic() < give_up, f"no UPDATE event arrived after {len(sampled)} device(s)"
        device = ctx.unique_name("ferry-")
        sent_wall[device] = datetime.now(timezone.utc)
        sampled[device] = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=60)
        out = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
            "DeviceId": device, "SampleTime": sampled[device], "Position": _PIER,
            "Accuracy": {"Horizontal": 8.0}, "PositionProperties": {"route": "bay"},
        }])
        assert out["Errors"] == [], f"the update was refused: {out['Errors']!r}"
        until = time.monotonic() + 20.0
        while env is None and time.monotonic() < until:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
            for msg in got.get("Messages", []):
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
                body = json.loads(msg["Body"])
                if env is None and body["detail"].get("DeviceId") in sampled:
                    env = body

    arrived_wall = datetime.now(timezone.utc)
    detail = env["detail"]
    device = detail["DeviceId"]
    assert detail["EventType"] == "UPDATE", f"EventType was {detail.get('EventType')!r}"
    assert detail["TrackerName"] == tracker, "the event named another tracker"
    assert detail["Position"] == _PIER, f"Position was {detail.get('Position')!r}"
    assert detail["Accuracy"] == {"Horizontal": 8.0}, f"Accuracy was {detail.get('Accuracy')!r}"
    assert detail["PositionProperties"] == {"route": "bay"}, (
        f"PositionProperties were {detail.get('PositionProperties')!r}"
    )
    event_sample = _instant(detail["SampleTime"])
    event_received = _instant(detail["ReceivedTime"])
    assert event_sample == sampled[device], (
        f"the event's SampleTime {detail['SampleTime']!r} is not the sent {sampled[device].isoformat()!r}"
    )
    # ReceivedTime is the service's own receipt instant: after the minute-old sample, and within a
    # generous clock-skew margin of the send and the arrival.
    skew = timedelta(seconds=30)
    assert event_received > event_sample + timedelta(seconds=30), (
        f"ReceivedTime {detail['ReceivedTime']!r} echoes or precedes the minute-old SampleTime"
    )
    assert sent_wall[device] - skew <= event_received <= arrived_wall + skew, (
        f"ReceivedTime {detail['ReceivedTime']!r} is outside the send-to-arrival interval"
    )

    stored = loc.get_device_position(TrackerName=tracker, DeviceId=device)
    assert stored["SampleTime"] == event_sample, (
        f"the stored SampleTime {stored['SampleTime'].isoformat()!r} differs from the event's"
    )
    assert sent_wall[device] - skew <= stored["ReceivedTime"] <= arrived_wall + skew, (
        f"the stored ReceivedTime {stored['ReceivedTime'].isoformat()!r} is outside the send-to-arrival interval"
    )
    history: list = []
    listed_by = time.monotonic() + 30.0
    while not history:
        history = loc.get_device_position_history(TrackerName=tracker, DeviceId=device)["DevicePositions"]
        if not history:
            assert time.monotonic() < listed_by, "the device's history stayed empty"
            time.sleep(2)
    assert [(h["SampleTime"], h["Position"]) for h in history] == [(event_sample, _PIER)], (
        f"the device's history holds {len(history)} sample(s), not the one the event reported"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
