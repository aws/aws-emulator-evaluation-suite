"""tracker-position-update-events-only-when-eventbridge-enabled."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tracker-position-update-events-only-when-eventbridge-enabled"
GROUP = "position-events"
SERVICES = ["events", "location", "sqs"]

# A custom source the rules also match, used only to prove the wiring is live.
_MARKER = "com.example.readiness"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _prime(events, sqs, url: str, resources: list, detail_type: str, detail: dict) -> None:
    """Resend a marker event the rule also matches until the queue holds it, so the rule and the
    queue policy are in effect before any device moves; events published earlier are not replayed.
    """
    marker = uuid.uuid4().hex
    for _ in range(10):
        sent = events.put_events(Entries=[{
            "Source": _MARKER, "DetailType": detail_type, "Resources": resources,
            "Detail": json.dumps(dict(detail, Marker=marker)),
        }])
        assert sent["FailedEntryCount"] == 0, f"PutEvents failed: {sent['Entries']!r}"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
            arrived = False
            for msg in got.get("Messages", []):
                arrived = arrived or json.loads(msg["Body"])["detail"].get("Marker") == marker
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if arrived:
                return
    raise AssertionError("the rule never delivered its marker event to the queue")


def _pull(sqs, url: str, into: list) -> None:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in got.get("Messages", []):
        if json.loads(msg["Body"])["source"] != "aws.geo":
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            continue
        into.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _converge(geo, sqs, url, seen, tracker, twin, tag, position) -> tuple[float, dict]:
    """Report a fresh device to ``tracker``, and the same to ``twin``, every 15 s (at most 10 times)
    until an UPDATE from ``tracker`` arrives; return its delivery latency and the event.
    """
    sent_at = {}
    for attempt in range(10):
        device = f"{tag}-{attempt}"
        for name in [tracker] + ([twin] if twin else []):
            _report(geo, name, device, position)
        sent_at[device] = time.monotonic()
        while time.monotonic() - sent_at[device] < 15:
            _pull(sqs, url, seen)
            hits = [e for e in seen if e["detail"].get("TrackerName") == tracker]
            if hits:
                return time.monotonic() - sent_at[hits[0]["detail"]["DeviceId"]], hits[0]
    raise AssertionError(f"no UPDATE from {tracker!r} after {len(sent_at)} reports: {seen!r}")


def _report(geo, tracker: str, device: str, position: list) -> None:
    out = geo.batch_update_device_position(
        TrackerName=tracker,
        Updates=[{
            "DeviceId": device,
            "SampleTime": datetime.now(timezone.utc) - timedelta(seconds=2),
            "Position": position,
            "Accuracy": {"Horizontal": 12.5},
        }],
    )
    assert out["Errors"] == [], f"update on {tracker!r} was refused: {out['Errors']!r}"


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Only a tracker with EventBridgeEnabled publishes "Location Device Position Event" UPDATE
    events; a default tracker stays silent for the same updates until UpdateTracker enables it.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    geo = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = {"sim2real": CHECK}

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-geopos-"), tags=label)[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    loud = ctx.unique_name("sim2real-xsvc-geopos-on-")
    loud_arn = geo.create_tracker(TrackerName=loud, EventBridgeEnabled=True, Tags=label)["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: geo.delete_tracker(TrackerName=loud), "ResourceNotFoundException"))
    quiet = ctx.unique_name("sim2real-xsvc-geopos-off-")
    quiet_arn = geo.create_tracker(TrackerName=quiet, Tags=label)["TrackerArn"]
    ctx.on_cleanup(_teardown(lambda: geo.delete_tracker(TrackerName=quiet), "ResourceNotFoundException"))
    shown = geo.describe_tracker(TrackerName=quiet)
    assert not shown.get("EventBridgeEnabled"), (
        f"a tracker created without the flag reads EventBridgeEnabled={shown.get('EventBridgeEnabled')!r}"
    )

    rule = ctx.unique_name("sim2real-xsvc-geopos-rule-")
    pattern = {
        "source": ["aws.geo", _MARKER],
        "detail-type": ["Location Device Position Event"],
        "resources": [loud_arn, quiet_arn],
    }
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }],
        })},
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "position-sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(
        _teardown(lambda: events.remove_targets(Rule=rule, Ids=["position-sink"]),
                  "ResourceNotFoundException")
    )

    _prime(events, sqs, url, [loud_arn], "Location Device Position Event", {"EventType": "READY"})

    seen: list = []
    spot = [139.25, 35.5]
    latency, update = _converge(geo, sqs, url, seen, loud, quiet, "scooter", spot)
    assert update["source"] == "aws.geo", f"source was {update['source']!r}"
    assert update["resources"] == [loud_arn], (
        f"the UPDATE named {len(update['resources'])} resource(s), expected only its tracker"
    )
    detail = update["detail"]
    assert detail["EventType"] == "UPDATE", f"EventType was {detail['EventType']!r}"
    assert detail["Position"] == spot, f"Position was {detail['Position']!r}, expected {spot!r}"
    assert detail.get("Accuracy") == {"Horizontal": 12.5}, f"Accuracy was {detail.get('Accuracy')!r}"
    assert "ReceivedTime" in detail and "SampleTime" in detail, f"detail keys were {sorted(detail)!r}"

    # Hold the default tracker's silence over three times the enabled twin's delivery latency.
    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        _pull(sqs, url, seen)
    stray = [e for e in seen if e["detail"].get("TrackerName") == quiet]
    assert stray == [], f"{len(stray)} UPDATE event(s) came from the default tracker: {stray!r}"

    geo.update_tracker(TrackerName=quiet, EventBridgeEnabled=True)
    flag = None
    for _ in range(10):
        flag = geo.describe_tracker(TrackerName=quiet).get("EventBridgeEnabled")
        if flag is True:
            break
        time.sleep(1)
    assert flag is True, f"after UpdateTracker, EventBridgeEnabled read {flag!r}"
    # Devices new to the tracker, so time-based filtering keeps each first update.
    _, late = _converge(geo, sqs, url, seen, quiet, None, "moped", spot)
    assert late["resources"] == [quiet_arn], (
        f"the enabled tracker's UPDATE named {len(late['resources'])} resource(s)"
    )
    assert late["detail"]["Position"] == spot, f"Position was {late['detail']['Position']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
