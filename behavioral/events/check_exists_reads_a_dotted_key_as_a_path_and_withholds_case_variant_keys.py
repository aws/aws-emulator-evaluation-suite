"""exists-reads-a-dotted-key-as-a-path-and-withholds-case-variant-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exists-reads-a-dotted-key-as-a-path-and-withholds-case-variant-keys"
GROUP = "event-pattern-matching"
SERVICES = ["events"]

_QUEUE_NOT_FOUND = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_DETAIL_TYPE = "sim2real-config-sample"
_KEY = "sim.key"

# label -> (detail fields beside the label, whether a leaf at the path sim -> key is present)
_SHAPES = {
    "nested-path": ({"sim": {"key": 1}}, True),
    "literal-dotted-key": ({"sim.key": 1}, True),
    "longer-dotted-key": ({"sim": {"key.x": 1}}, False),
    "outer-key-recased": ({"Sim": {"key": 1}}, False),
    "inner-key-recased": ({"sim": {"Key": 1}}, False),
    "literal-key-recased": ({"SIM.key": 1}, False),
    "parent-is-scalar": ({"sim": 1}, False),
    "absent": ({}, False),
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


def _probe(ctx, source: str, fields: dict) -> str:
    """A complete event for TestEventPattern whose detail is ``fields``."""
    return json.dumps({
        "id": "1f2e3d4c-5b6a-4798-8a9b-0c1d2e3f4a5b", "version": "0", "account": ctx.account,
        "region": ctx.region, "source": source, "detail-type": _DETAIL_TYPE,
        "time": "2025-04-08T21:00:00Z", "resources": [], "detail": fields,
    })


def _own_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-exdot-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_NOT_FOUND))
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _wire_rule(ctx, events, sqs, bus: str, pattern: dict, queue: tuple[str, str]) -> None:
    """A rule on ``bus`` forwarding what ``pattern`` matches to ``queue``, the queue's only sender."""
    url, queue_arn = queue
    name = ctx.unique_name("sim2real-exdot-rule-")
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


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """`exists` on a dotted pattern key "sim.key" reads it as the path sim -> key, so a nested or a
    literal dotted key satisfies it, while a recased key, a longer key or a scalar parent does not.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.exdot.")
    pattern = {"source": [source], "detail": {_KEY: [{"exists": True}]}}
    absent_pattern = {"source": [source], "detail": {_KEY: [{"exists": False}]}}

    present = {
        label: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                         Event=_probe(ctx, source, fields))["Result"]
        for label, (fields, _) in _SHAPES.items()
    }
    expected = {label: held for label, (_, held) in _SHAPES.items()}
    assert present == expected, (
        f"TestEventPattern of exists:true on {_KEY!r}: got {present!r}, expected {expected!r}"
    )
    missing = {
        label: events.test_event_pattern(EventPattern=json.dumps(absent_pattern),
                                         Event=_probe(ctx, source, fields))["Result"]
        for label, (fields, _) in _SHAPES.items()
    }
    complement = {label: not held for label, held in expected.items()}
    assert missing == complement, (
        f"TestEventPattern of exists:false on {_KEY!r}: got {missing!r}, expected {complement!r}"
    )

    bus = ctx.unique_name("sim2real-exdot-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    filtered = _own_queue(ctx, sqs, "filtered")
    absent = _own_queue(ctx, sqs, "absent")
    every = _own_queue(ctx, sqs, "every")
    _wire_rule(ctx, events, sqs, bus, pattern, filtered)
    _wire_rule(ctx, events, sqs, bus, absent_pattern, absent)
    # The source-only rule receives every event sent: the delivery control.
    _wire_rule(ctx, events, sqs, bus, {"source": [source]}, every)

    labels = list(_SHAPES)
    for start in range(0, len(labels), 10):
        batch = [{"EventBusName": bus, "Source": source, "DetailType": _DETAIL_TYPE,
                  "Detail": json.dumps({**_SHAPES[label][0], "label": label})}
                 for label in labels[start:start + 10]]
        sent = events.put_events(Entries=batch)
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    admitted = {label for label, ok in expected.items() if ok}
    withheld = set(labels) - admitted
    left = ctx.time_left()
    left = 280.0 if left is None else left
    wait_s = max(30.0, min(180.0, left - 60.0))
    began = time.monotonic()
    seen_every: set = set()
    seen_filtered: set = set()
    seen_absent: set = set()
    while not (set(labels) <= seen_every and admitted <= seen_filtered
               and withheld <= seen_absent):
        if time.monotonic() - began > wait_s:
            raise AssertionError(
                f"after {wait_s:.0f} s the control queue lacked {sorted(set(labels) - seen_every)!r}, "
                f"the exists:true queue lacked {sorted(admitted - seen_filtered)!r} "
                f"and the exists:false queue lacked {sorted(withheld - seen_absent)!r}"
            )
        seen_every |= _take(sqs, every[0])
        seen_filtered |= _take(sqs, filtered[0])
        seen_absent |= _take(sqs, absent[0])
    latency = time.monotonic() - began

    # A wrongly admitted event would arrive within the control's latency; hold three times that.
    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        seen_filtered |= _take(sqs, filtered[0])
        seen_absent |= _take(sqs, absent[0])
    assert seen_filtered == admitted, (
        f"the exists:true rule delivered {sorted(seen_filtered)!r}; "
        f"expected exactly {sorted(admitted)!r}"
    )
    assert seen_absent == withheld, (
        f"the exists:false rule delivered {sorted(seen_absent)!r}; "
        f"expected exactly {sorted(withheld)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
