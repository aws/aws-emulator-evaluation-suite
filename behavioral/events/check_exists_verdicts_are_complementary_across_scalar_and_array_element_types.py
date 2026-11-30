"""exists-verdicts-are-complementary-across-scalar-and-array-element-types."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exists-verdicts-are-complementary-across-scalar-and-array-element-types"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]

DETAIL_TYPE = "InventoryAdjusted"
SOURCE = "sim2real.warehouse"

# JSON text placed at detail.meta.flag (None: the leaf is left out), and whether it counts as present.
CASES = [
    ("leaf-missing", None, False),
    ("plain-string", '"on"', True),
    ("negative-float", "-2.75", True),
    ("boolean-true", "true", True),
    ("json-null", "null", True),
    ("array-of-null", "[null]", True),
    ("array-of-numbers", "[3, 4]", True),
    ("array-of-mixed-scalars", '["x", 7, false]', True),
    ("plain-object", '{"k": 1}', False),
    ("array-of-objects", '[{"k": 1}]', False),
    ("nested-empty-array", "[[]]", False),
]

PATTERNS = {
    "present": {"detail-type": [DETAIL_TYPE], "detail": {"meta": {"flag": [{"exists": True}]}}},
    "absent": {"detail-type": [DETAIL_TYPE], "detail": {"meta": {"flag": [{"exists": False}]}}},
}

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _detail_text(label: str, flag: str | None) -> str:
    meta = '{"other": 1}' if flag is None else '{"flag": ' + flag + "}"
    return '{"case": "' + label + '", "meta": ' + meta + "}"


def _event_text(ctx, detail: str) -> str:
    head = json.dumps({
        "id": "0d6a3c1e-5b7f-4e2a-9c8d-7f1e2a3b4c5d", "version": "0", "detail-type": DETAIL_TYPE,
        "source": SOURCE, "account": ctx.account, "time": "2025-03-04T05:06:07Z",
        "region": ctx.region, "resources": [],
    })
    return head[:-1] + ', "detail": ' + detail + "}"


def _queue(ctx, sqs, rules_arn_prefix: str) -> tuple[str, str]:
    """A queue of the check's own that only rules on the check's own bus may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-exists-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnLike": {"aws:SourceArn": rules_arn_prefix + "*"}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _rule(ctx, events, bus: str, pattern: dict, queue_arn: str) -> None:
    name = ctx.unique_name("sim2real-exists-rule-")
    events.put_rule(Name=name, EventBusName=bus, EventPattern=json.dumps(pattern),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, EventBusName=bus),
                             "ResourceNotFoundException"))
    out = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=name, EventBusName=bus, Ids=["sink"]),
        "ResourceNotFoundException"))
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue: {out['FailedEntries']!r}"


def _receive(sqs, url: str, wait_s: int) -> set:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=wait_s).get("Messages", [])
    return {json.loads(m["Body"])["detail"]["case"] for m in msgs}


def _delivered(ctx, sqs, queues: dict, wanted: dict) -> dict:
    """Case labels each queue receives: polled until every wanted one arrived, then drained twice more."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60.0))
    got = {k: set() for k in queues}
    while not all(wanted[k] <= got[k] for k in queues):
        if time.monotonic() > deadline:
            missing = {k: sorted(wanted[k] - got[k]) for k in queues}
            raise AssertionError(f"matching events never reached their rule's queue: {missing!r}")
        for k, url in queues.items():
            got[k] |= _receive(sqs, url, 1)
    # Each non-match rode in the same PutEvents burst as the matches its rule already delivered;
    # these last long polls only catch a straggler from that burst.
    for _ in range(2):
        for k, url in queues.items():
            got[k] |= _receive(sqs, url, 2)
    return got


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every event put on a bus reaches exactly one of an `exists: true` and an `exists: false` rule
    on the same leaf: a scalar, null or array of scalars is present, an object, an array of objects
    or of arrays and a missing leaf are absent, and TestEventPattern gives the same verdicts.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-exists-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rules_arn_prefix = bus_arn.replace(":event-bus/", ":rule/", 1) + "/"

    queues = {}
    for label, pattern in PATTERNS.items():
        url, arn = _queue(ctx, sqs, rules_arn_prefix)
        _rule(ctx, events, bus, pattern, arn)
        queues[label] = url

    details = {label: _detail_text(label, flag) for label, flag, _ in CASES}
    entries = [{"Source": SOURCE, "DetailType": DETAIL_TYPE, "Detail": text, "EventBusName": bus}
               for text in details.values()]
    for start in range(0, len(entries), 10):
        put = events.put_events(Entries=entries[start:start + 10])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"

    wanted = {"present": {label for label, _, want in CASES if want},
              "absent": {label for label, _, want in CASES if not want}}
    got = _delivered(ctx, sqs, queues, wanted)

    both = sorted(got["present"] & got["absent"])
    assert both == [], f"events delivered by both the exists:true and exists:false rule: {both!r}"
    assert got == wanted, (
        f"delivered per rule {({k: sorted(v) for k, v in got.items()})!r}, "
        f"expected {({k: sorted(v) for k, v in wanted.items()})!r}")

    disagree = []
    for label, _, want in CASES:
        event = _event_text(ctx, details[label])
        verdicts = {k: events.test_event_pattern(EventPattern=json.dumps(p), Event=event)["Result"]
                    for k, p in PATTERNS.items()}
        if verdicts != {"present": want, "absent": not want}:
            disagree.append((label, verdicts))
    assert disagree == [], f"TestEventPattern differs from what the rules delivered: {disagree!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
