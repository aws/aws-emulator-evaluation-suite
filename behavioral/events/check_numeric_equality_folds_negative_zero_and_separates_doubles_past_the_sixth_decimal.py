"""numeric-equality-folds-negative-zero-and-separates-doubles-past-the-sixth-decimal."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-equality-folds-negative-zero-and-separates-doubles-past-the-sixth-decimal"
GROUP = "event-pattern-matching"
SERVICES = ["events"]

_QUEUE_NOT_FOUND = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DETAIL_TYPE = "sim2real-gauge-sample"
# Either operand admits the event: values in one field's list are alternatives.
_MATCHERS = [{"numeric": ["=", 0]}, {"numeric": ["=", 0.1]}]

# label -> (JSON text of detail.level, whether either equality holds for it)
_SPELLINGS = {
    "zero": ("0", True),
    "negative-zero": ("-0", True),
    "negative-zero-fraction": ("-0.0", True),
    "zero-with-exponent": ("0e5", True),
    "ten-to-minus-seven": ("1e-7", False),
    "ten-to-minus-three-hundred": ("1e-300", False),
    "smallest-subnormal": ("4.9e-324", False),
    "negative-tiny": ("-1e-300", False),
    "one-tenth": ("0.1", True),
    "one-tenth-seventeen-digits": ("0.10000000000000001", True),
    "one-tenth-as-exponent": ("1e-1", True),
    "seventh-decimal-apart": ("0.1000001", False),
    "tenth-decimal-apart": ("0.1000000001", False),
    "next-double-below-one-tenth": ("0.09999999999999999", False),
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


def _detail_text(level: str, label: str) -> str:
    """Detail JSON keeping ``level`` exactly as spelled; a serializer would respell it."""
    return '{"level": ' + level + ', "label": ' + json.dumps(label) + "}"


def _probe(ctx, source: str, level: str, label: str) -> str:
    head = json.dumps({
        "id": "c3d4e5f6-0718-4293-a4b5-c6d7e8f90a1b", "version": "0", "account": ctx.account,
        "region": ctx.region, "source": source, "detail-type": _DETAIL_TYPE,
        "time": "2025-11-20T05:10:00Z", "resources": [],
    })
    return head[:-1] + ', "detail": ' + _detail_text(level, label) + "}"


def _own_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-numeq-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_NOT_FOUND))
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _wire_rule(ctx, events, sqs, bus: str, pattern: dict, queue: tuple[str, str]) -> None:
    """A rule on ``bus`` forwarding what ``pattern`` matches to ``queue``, the queue's only sender."""
    url, queue_arn = queue
    name = ctx.unique_name("sim2real-numeq-rule-")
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
    """`numeric` "=" compares binary64 doubles: -0 equals 0 and 0.10000000000000001 equals 0.1,
    while 1e-7, a subnormal and values apart only past the sixth decimal stay distinct.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.numeq.")
    pattern = {"source": [source], "detail": {"level": _MATCHERS}}

    verdicts = {
        label: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                         Event=_probe(ctx, source, text, label))["Result"]
        for label, (text, _) in _SPELLINGS.items()
    }
    expected = {label: equal for label, (_, equal) in _SPELLINGS.items()}
    assert verdicts == expected, (
        f"TestEventPattern verdicts for {_MATCHERS!r}: got {verdicts!r}, expected {expected!r}"
    )

    bus = ctx.unique_name("sim2real-numeq-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    filtered = _own_queue(ctx, sqs, "filtered")
    every = _own_queue(ctx, sqs, "every")
    _wire_rule(ctx, events, sqs, bus, pattern, filtered)
    # The source-only rule receives every event sent: the delivery control.
    _wire_rule(ctx, events, sqs, bus, {"source": [source]}, every)

    labels = list(_SPELLINGS)
    for start in range(0, len(labels), 10):
        batch = [{"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
                  "Detail": _detail_text(_SPELLINGS[label][0], label)}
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
