"""tracker-update-disabling-eventbridge-stops-update-events."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tracker-update-disabling-eventbridge-stops-update-events"
GROUP = "eventing"
SERVICES = ["events", "location"]

_YARD = [151.2093, -33.8688]


def _gone_ok(undo, *codes: str):
    """Wrap ``undo`` so a not-found answer counts as deleted and any other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return call


def _pull(sqs, url: str, into: dict) -> None:
    """Add what one receive returns to ``into`` (event id -> envelope) and delete it from the queue."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in got.get("Messages", []):
        env = json.loads(msg["Body"])
        into[env["id"]] = env
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _flag_settles(loc, name: str, want: bool) -> None:
    """Poll DescribeTracker until EventBridgeEnabled reads ``want``; raise after 30 s."""
    until = time.monotonic() + 30.0
    while True:
        flag = loc.describe_tracker(TrackerName=name)["EventBridgeEnabled"]
        if flag is want:
            return
        assert time.monotonic() < until, f"EventBridgeEnabled still describes as {flag!r}, not {want!r}"
        time.sleep(2)


def _devices(seen: dict) -> set:
    return {e["detail"].get("DeviceId") for e in seen.values()}


def _round(ctx, loc, sqs, url, seen, quiet, steady, *, wait_quiet: bool):
    """Report one new device to each tracker and wait up to 120 s for the steady one's event; then
    hold three times its latency (at least 10 s), or wait for the quiet one's when ``wait_quiet``.
    Returns (quiet device, steady event arrived, quiet event arrived)."""
    pair = {}
    for name in (quiet, steady):
        pair[name] = ctx.unique_name("crate-")
        out = loc.batch_update_device_position(TrackerName=name, Updates=[{
            "DeviceId": pair[name], "SampleTime": datetime.now(timezone.utc) - timedelta(seconds=10),
            "Position": _YARD,
        }])
        assert out["Errors"] == [], f"the update on {name!r} was refused: {out['Errors']!r}"
    start = time.monotonic()
    give_up = start + 120.0
    while pair[steady] not in _devices(seen) and time.monotonic() < give_up:
        _pull(sqs, url, seen)
    if pair[steady] not in _devices(seen):
        return pair[quiet], False, pair[quiet] in _devices(seen)
    latency = time.monotonic() - start
    if wait_quiet:
        while pair[quiet] not in _devices(seen) and time.monotonic() < give_up:
            _pull(sqs, url, seen)
    else:
        # The twin's event is the barrier; the hold lets an event sent with it land.
        hold_until = time.monotonic() + max(10.0, 3.0 * latency)
        while time.monotonic() < hold_until:
            _pull(sqs, url, seen)
    return pair[quiet], True, pair[quiet] in _devices(seen)


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateTracker with EventBridgeEnabled false stops a tracker's UPDATE events while it still
    stores positions and an enabled twin keeps sending; setting it true again resumes them.

    Reference: https://docs.aws.amazon.com/location/latest/developerguide/location-events.html
    """
    loc, events, sqs = ctx.client("location"), ctx.client("events"), ctx.client("sqs")
    label = {"sim2real": CHECK}

    arns = {}
    for role in ("quiet", "steady"):
        name = ctx.unique_name(f"sim2real-xsvc-{role}")
        arns[name] = loc.create_tracker(TrackerName=name, EventBridgeEnabled=True, Tags=label)["TrackerArn"]
        ctx.on_cleanup(_gone_ok(lambda n=name: loc.delete_tracker(TrackerName=n),
                                "ResourceNotFoundException"))
        assert re.fullmatch(rf"arn:aws[a-z-]*:geo:{re.escape(ctx.region)}:{ctx.account}:tracker/"
                            rf"{re.escape(name)}", arns[name]), f"tracker ARN has an unexpected form: {arns[name]!r}"
    quiet, steady = list(arns)

    queue = ctx.unique_name("sim2real-xsvc-quiet")
    url = sqs.create_queue(QueueName=queue, tags=label)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        f"queue URL has an unexpected form: {url!r}"
    )
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}",
                        q_arn), f"queue ARN has an unexpected form: {q_arn!r}"

    rule = ctx.unique_name("sim2real-xsvc-quiet")
    rule_arn = events.put_rule(Name=rule, Tags=[{"Key": "sim2real", "Value": CHECK}], EventPattern=json.dumps({
        "source": ["aws.geo"],
        "detail-type": ["Location Device Position Event"],
        "detail": {"TrackerName": [quiet, steady]},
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

    # Both trackers deliver before the change, so the rule matches each of them.
    seen: dict = {}
    warmed = False
    for _ in range(4):
        _, steady_ok, quiet_ok = _round(ctx, loc, sqs, url, seen, quiet, steady, wait_quiet=True)
        warmed = steady_ok and quiet_ok
        if warmed:
            break
    assert warmed, f"the two trackers never both delivered; the queue held {len(seen)} event(s)"

    loc.update_tracker(TrackerName=quiet, EventBridgeEnabled=False)
    _flag_settles(loc, quiet, False)

    # Once the flag describes as false, no update to the disabled tracker sends an event; each
    # round's twin delivery is the barrier.
    quiet_rounds = []
    for _ in range(2):
        device, steady_ok, _ = _round(ctx, loc, sqs, url, seen, quiet, steady, wait_quiet=False)
        assert steady_ok, (
            f"the tracker that keeps EventBridge enabled sent no UPDATE event in 120 s; "
            f"{len(quiet_rounds)} quiet round(s) before it, {len(seen)} event(s) seen"
        )
        quiet_rounds.append(device)
    leaked = [e for e in seen.values() if e["detail"].get("DeviceId") in quiet_rounds]
    assert leaked == [], f"{len(leaked)} event(s) came from the disabled tracker: {leaked!r}"

    for device in quiet_rounds:
        stored = loc.get_device_position(TrackerName=quiet, DeviceId=device)
        assert stored["Position"] == _YARD, f"the disabled tracker stored {stored['Position']!r}"

    loc.update_tracker(TrackerName=quiet, EventBridgeEnabled=True)
    _flag_settles(loc, quiet, True)
    resumed = False
    for _ in range(4):
        device, steady_ok, resumed = _round(ctx, loc, sqs, url, seen, quiet, steady, wait_quiet=True)
        assert steady_ok, "the tracker that kept EventBridge enabled stopped sending UPDATE events"
        if resumed:
            break
    assert resumed, "the re-enabled tracker sent no UPDATE event in 4 rounds"
    late = [e for e in seen.values() if e["detail"].get("DeviceId") in quiet_rounds]
    assert late == [], f"{len(late)} event(s) arrived late for updates sent while disabled: {late!r}"
    back = [e for e in seen.values() if e["detail"].get("DeviceId") == device]
    assert back[0]["resources"] == [arns[quiet]], (
        f"the resumed UPDATE named {len(back[0]['resources'])} resource(s), not the tracker alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
