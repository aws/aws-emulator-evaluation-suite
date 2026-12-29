"""prefix-on-the-envelope-time-withholds-events-stamped-outside-the-named-hours."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-on-the-envelope-time-withholds-events-stamped-outside-the-named-hours"
GROUP = "event-pattern-matching"
SERVICES = ["events"]

_QUEUE_NOT_FOUND = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DETAIL_TYPE = "sim2real-shift-sample"
_OPERAND = "2024-02-29T1"

# label -> (the event's time, whether it starts with the operand)
_STAMPS = {
    "ten-oclock": ("2024-02-29T10:15:00Z", True),
    "last-second-of-nineteen": ("2024-02-29T19:59:59Z", True),
    "hour-before": ("2024-02-29T09:59:59Z", False),
    "hour-after": ("2024-02-29T20:00:00Z", False),
    "next-day": ("2024-03-01T10:15:00Z", False),
    "previous-day": ("2024-02-28T10:15:00Z", False),
    "next-year": ("2025-02-28T11:00:00Z", False),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _probe(ctx, source: str, stamp: str) -> str:
    """A complete event for TestEventPattern stamped with ``stamp``."""
    return json.dumps({
        "id": "7e8f9a0b-1c2d-4e3f-9a4b-5c6d7e8f9a0b", "version": "0", "account": ctx.account,
        "region": ctx.region, "source": source, "detail-type": _DETAIL_TYPE,
        "time": stamp, "resources": [], "detail": {},
    })


def _own_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-tmpfx-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_NOT_FOUND))
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _wire_rule(ctx, events, sqs, bus: str, pattern: dict, queue: tuple[str, str]) -> None:
    """A rule on ``bus`` forwarding what ``pattern`` matches to ``queue``, the queue's only sender."""
    url, queue_arn = queue
    name = ctx.unique_name("sim2real-tmpfx-rule-")
    rule_arn = events.put_rule(Name=name, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda n=name: events.delete_rule(Name=n, EventBusName=bus),
                             "ResourceNotFoundException"))
    statement = {"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": queue_arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    put = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda n=name: events.remove_targets(Rule=n, EventBusName=bus, Ids=["q"]),
        "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets left entries out: {put['FailedEntries']!r}"


def _take(sqs, url: str) -> dict:
    """Label -> delivered time of the events one receive returns; each is deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    stamps = {}
    for msg in got.get("Messages", []):
        body = json.loads(msg["Body"])
        stamps[body["detail"]["label"]] = body["time"]
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return stamps


def _instant(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `prefix` on the envelope `time` admits only events stamped within the hours it names and
    withholds the neighbouring hour, day and year, with the time PutEvents set delivered as sent.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.tmpfx.")
    pattern = {"source": [source], "time": [{"prefix": _OPERAND}]}

    verdicts = {
        label: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                         Event=_probe(ctx, source, stamp))["Result"]
        for label, (stamp, _) in _STAMPS.items()
    }
    expected = {label: inside for label, (_, inside) in _STAMPS.items()}
    assert verdicts == expected, (
        f"TestEventPattern verdicts for prefix {_OPERAND!r}: got {verdicts!r}, expected {expected!r}"
    )

    bus = ctx.unique_name("sim2real-tmpfx-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    filtered = _own_queue(ctx, sqs, "filtered")
    every = _own_queue(ctx, sqs, "every")
    _wire_rule(ctx, events, sqs, bus, pattern, filtered)
    # The source-only rule receives every event sent: the delivery control.
    _wire_rule(ctx, events, sqs, bus, {"source": [source]}, every)

    labels = list(_STAMPS)
    for start in range(0, len(labels), 10):
        batch = [{"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
                  "Time": _instant(_STAMPS[label][0]), "Detail": json.dumps({"label": label})}
                 for label in labels[start:start + 10]]
        sent = events.put_events(Entries=batch)
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    admitted = {label for label, ok in expected.items() if ok}
    left = ctx.time_left()
    left = 280.0 if left is None else left
    wait_s = max(30.0, min(180.0, left - 60.0))
    began = time.monotonic()
    seen_every: dict = {}
    seen_filtered: dict = {}
    while not (set(labels) <= set(seen_every) and admitted <= set(seen_filtered)):
        if time.monotonic() - began > wait_s:
            raise AssertionError(
                f"after {wait_s:.0f} s the control queue lacked {sorted(set(labels) - set(seen_every))!r} "
                f"and the filtered queue lacked {sorted(admitted - set(seen_filtered))!r}"
            )
        seen_every.update(_take(sqs, every[0]))
        seen_filtered.update(_take(sqs, filtered[0]))
    latency = time.monotonic() - began

    # A wrongly admitted event would arrive within the control's latency; hold three times that.
    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        seen_filtered.update(_take(sqs, filtered[0]))
    sent_stamps = {label: stamp for label, (stamp, _) in _STAMPS.items()}
    assert seen_every == sent_stamps, (
        f"the control queue's events carried times {seen_every!r}; PutEvents set {sent_stamps!r}"
    )
    assert set(seen_filtered) == admitted, (
        f"the rule delivered {sorted(seen_filtered)!r}; expected exactly {sorted(admitted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
