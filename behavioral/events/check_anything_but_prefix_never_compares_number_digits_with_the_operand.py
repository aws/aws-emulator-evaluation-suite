"""anything-but-prefix-never-compares-number-digits-with-the-operand."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-prefix-never-compares-number-digits-with-the-operand"
GROUP = "event-pattern-matching"
SERVICES = ["events"]

_QUEUE_NOT_FOUND = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DETAIL_TYPE = "sim2real-counter-sample"
_MATCHER = {"anything-but": {"prefix": "12"}}

# label -> (detail.code as sent, whether the matcher admits the event)
_VALUES = {
    "number-with-leading-digits": (123, True),
    "number-equal-to-operand": (12, True),
    "fraction-with-leading-digits": (120.5, True),
    "negative-number": (-12, True),
    "null": (None, True),
    "string-with-prefix": ("123", False),
    "string-equal-to-operand": ("12", False),
    "string-with-infix": ("x123", True),
    "array-of-one-number": ([123], True),
    "array-of-prefixed-string-and-number": (["123", 5], True),
    "array-of-prefixed-strings": (["123", "124"], False),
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


def _probe(ctx, source: str, code) -> str:
    """A complete event for TestEventPattern whose detail carries ``code``."""
    return json.dumps({
        "id": "6a1e0f3c-2b7d-4c8e-9f10-a2b3c4d5e6f7", "version": "0", "account": ctx.account,
        "region": ctx.region, "source": source, "detail-type": _DETAIL_TYPE,
        "time": "2025-07-14T08:30:00Z", "resources": [], "detail": {"code": code},
    })


def _own_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-abpn-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_NOT_FOUND))
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _wire_rule(ctx, events, sqs, bus: str, pattern: dict, queue: tuple[str, str]) -> None:
    """A rule on ``bus`` forwarding what ``pattern`` matches to ``queue``, the queue's only sender."""
    url, queue_arn = queue
    name = ctx.unique_name("sim2real-abpn-rule-")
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


def _take(sqs, url: str) -> set:
    """Labels of the events one receive returns; each message is deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    labels = set()
    for msg in got.get("Messages", []):
        labels.add(json.loads(msg["Body"])["detail"]["label"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return labels


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`anything-but` `prefix` "12" admits numbers such as 123 or 12, since only strings are
    compared, and withholds the strings "123" and "12" and an array of only such strings.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.abpn.")
    pattern = {"source": [source], "detail": {"code": [_MATCHER]}}

    verdicts = {
        label: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                         Event=_probe(ctx, source, value))["Result"]
        for label, (value, _) in _VALUES.items()
    }
    expected = {label: admitted for label, (_, admitted) in _VALUES.items()}
    assert verdicts == expected, (
        f"TestEventPattern verdicts for {_MATCHER!r}: got {verdicts!r}, expected {expected!r}"
    )

    bus = ctx.unique_name("sim2real-abpn-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    filtered = _own_queue(ctx, sqs, "filtered")
    every = _own_queue(ctx, sqs, "every")
    _wire_rule(ctx, events, sqs, bus, pattern, filtered)
    # The source-only rule receives every event sent: the delivery control.
    _wire_rule(ctx, events, sqs, bus, {"source": [source]}, every)

    labels = list(_VALUES)
    for start in range(0, len(labels), 10):
        batch = [{"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
                  "Detail": json.dumps({"code": _VALUES[label][0], "label": label})}
                 for label in labels[start:start + 10]]
        sent = events.put_events(Entries=batch)
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    admitted = {label for label, ok in expected.items() if ok}
    left = ctx.time_left()
    left = 280.0 if left is None else left
    wait_s = max(30.0, min(180.0, left - 60.0))
    began = time.monotonic()
    seen_every: set = set()
    seen_filtered: set = set()
    while not (set(labels) <= seen_every and admitted <= seen_filtered):
        if time.monotonic() - began > wait_s:
            raise AssertionError(
                f"after {wait_s:.0f} s the control queue lacked {sorted(set(labels) - seen_every)!r} "
                f"and the filtered queue lacked {sorted(admitted - seen_filtered)!r}"
            )
        seen_every |= _take(sqs, every[0])
        seen_filtered |= _take(sqs, filtered[0])
    latency = time.monotonic() - began

    # A wrongly admitted event would arrive within the control's latency; hold three times that.
    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        seen_filtered |= _take(sqs, filtered[0])
    assert seen_filtered == admitted, (
        f"the rule delivered {sorted(seen_filtered)!r}; expected exactly {sorted(admitted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
