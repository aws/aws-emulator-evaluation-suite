"""position-update-event-withheld-until-tracker-enables-eventbridge."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "position-update-event-withheld-until-tracker-enables-eventbridge"
GROUP = "position-events"
SERVICES = ["events", "location"]

_HARBOUR = [151.2093, -33.8688]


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


class _Inbox:
    """Position-event envelopes read off one queue, grouped by the tracker that emitted them."""

    def __init__(self, sqs, url: str):
        self.sqs, self.url, self.by_tracker = sqs, url, {}

    def pull(self) -> None:
        resp = self.sqs.receive_message(QueueUrl=self.url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        for msg in resp.get("Messages", []):
            env = json.loads(msg["Body"])
            self.by_tracker.setdefault(env["detail"]["TrackerName"], {})[env["id"]] = env
            self.sqs.delete_message(QueueUrl=self.url, ReceiptHandle=msg["ReceiptHandle"])

    def of(self, tracker: str, device: str | None = None) -> list:
        envs = self.by_tracker.get(tracker, {}).values()
        return [e for e in envs if device is None or e["detail"]["DeviceId"] == device]


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """What ``observe()`` returns at the end of ``max(floor_s, factor * latency_s)`` seconds of polling."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    while True:
        seen = observe()
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _update(loc, tracker: str, device: str) -> None:
    out = loc.batch_update_device_position(TrackerName=tracker, Updates=[{
        "DeviceId": device, "SampleTime": datetime.now(timezone.utc), "Position": _HARBOUR,
    }])
    assert out["Errors"] == [], f"the update on {tracker!r} was refused: {out['Errors']!r}"


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A tracker without EventBridge enabled emits no UPDATE event while its twin with it enabled
    does; once UpdateTracker enables it, the same tracker's next update is delivered.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc = ctx.client("location")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    loud = ctx.unique_name("sim2real-xsvc-loud-")
    quiet = ctx.unique_name("sim2real-xsvc-quiet-")
    for name, enabled in ((loud, True), (quiet, False)):
        loc.create_tracker(TrackerName=name, EventBridgeEnabled=enabled, Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: loc.delete_tracker(TrackerName=n),
                                 "ResourceNotFoundException"))
    flag = loc.describe_tracker(TrackerName=quiet).get("EventBridgeEnabled")
    assert flag is False, f"a tracker created with EventBridgeEnabled=False describes it as {flag!r}"

    rule = ctx.unique_name("sim2real-xsvc-twinrule-")
    rule_arn = events.put_rule(
        Name=rule, State="ENABLED", Tags=[{"Key": "sim2real", "Value": CHECK}],
        EventPattern=json.dumps({
            "source": ["aws.geo"],
            "detail-type": ["Location Device Position Event"],
            "detail": {"TrackerName": [loud, quiet]},
        }),
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-twinq-"), tags={"sim2real": CHECK}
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
    tgt = events.put_targets(Rule=rule, Targets=[{"Id": "twinq", "Arn": q_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["twinq"]),
                             "ResourceNotFoundException"))
    assert tgt["FailedEntryCount"] == 0, f"PutTargets refused the queue: {tgt['FailedEntries']!r}"

    inbox = _Inbox(sqs, url)

    def quiet_seen():
        inbox.pull()
        return inbox.of(quiet)

    # A new rule can take a moment to start matching, so each attempt reports one new device to
    # both trackers at once; the enabled twin's first delivery is the barrier for the other.
    latency = None
    before: set = set()
    for _ in range(8):
        device = ctx.unique_name("ferry-")
        before.add(device)
        sent_at = time.monotonic()
        _update(loc, loud, device)
        _update(loc, quiet, device)
        while latency is None and time.monotonic() - sent_at < 30.0:
            inbox.pull()
            if inbox.of(loud, device):
                latency = time.monotonic() - sent_at
        if latency is not None:
            break
    assert latency is not None, "the tracker with EventBridge enabled never delivered an UPDATE event"
    leaked = _absent_for(quiet_seen, latency)
    assert leaked == [], f"{len(leaked)} event(s) came from the tracker without EventBridge: {leaked!r}"
    stored = loc.get_device_position(TrackerName=quiet, DeviceId=device)
    assert stored["Position"] == _HARBOUR, f"the quiet tracker stored {stored['Position']!r}"

    loc.update_tracker(TrackerName=quiet, EventBridgeEnabled=True)
    flag = loc.describe_tracker(TrackerName=quiet).get("EventBridgeEnabled")
    assert flag is True, f"after UpdateTracker, EventBridgeEnabled describes as {flag!r}"

    # The setting can take a moment to reach the event path: send each attempt from a new
    # device, so time-based filtering never drops it, and stop at the first delivery.
    delivered: list = []
    for _ in range(8):
        _update(loc, quiet, ctx.unique_name("ferry-"))
        deadline = time.monotonic() + max(15.0, 3 * latency)
        while not delivered and time.monotonic() < deadline:
            inbox.pull()
            delivered = inbox.of(quiet)
        if delivered:
            break
    assert delivered, "the tracker never emitted an UPDATE event after EventBridge was enabled"
    detail = delivered[0]["detail"]
    assert detail["EventType"] == "UPDATE", f"EventType was {detail.get('EventType')!r}"
    assert detail["DeviceId"] not in before, "an update sent before EventBridge was enabled was delivered"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
