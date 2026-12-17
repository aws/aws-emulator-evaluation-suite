"""nested-null-leaf-rule-delivers-events-whose-leaf-is-null-and-whose-sibling-key-matches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nested-null-leaf-rule-delivers-events-whose-leaf-is-null-and-whose-sibling-key-matches"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

# detail.kind == "refund" AND detail.review.closedBy is JSON null
_PATTERN_DETAIL = {"kind": ["refund"], "review": {"closedBy": [None]}}

# (case, detail fields besides the tag, does the pattern match)
_CASES = [
    ("null-leaf", {"kind": "refund", "review": {"closedBy": None}}, True),
    ("null-leaf-with-siblings", {"kind": "refund", "review": {"closedBy": None, "notes": "x"}}, True),
    ("null-leaf-in-object-array",
     {"kind": "refund", "review": [{"closedBy": "agent-7"}, {"closedBy": None}]}, True),
    ("null-leaf-other-kind", {"kind": "charge", "review": {"closedBy": None}}, False),
    ("leaf-is-a-name", {"kind": "refund", "review": {"closedBy": "agent-7"}}, False),
    ("leaf-missing", {"kind": "refund", "review": {"notes": "x"}}, False),
    ("parent-is-null", {"kind": "refund", "review": None}, False),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _verdict(events, ctx, pattern: dict, source: str, detail: dict) -> bool:
    """TestEventPattern's answer for ``detail`` inside a complete envelope."""
    envelope = {
        "version": "0", "source": source, "detail-type": "payment-reviewed",
        "id": "9e8d7c6b-5a49-4382-a716-b5c4d3e2f1a0", "time": "2021-12-31T00:00:01Z",
        "account": ctx.account, "region": ctx.region, "resources": [], "detail": detail,
    }
    return events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(envelope))["Result"]


def _queue_rule(ctx, events, bus: str, label: str, pattern: dict, queue_arn: str) -> str:
    """A rule on ``bus`` forwarding ``{"via": label, "tag": <detail.tag>}`` to the queue."""
    rule = ctx.unique_name(f"sim2real-nullleaf-{label}-")
    arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "review-sink", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": {"t": "$.detail.tag"},
                             "InputTemplate": '{"via": "' + label + '", "tag": <t>}'},
    }])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["review-sink"]),
        "ResourceNotFoundException"))
    return arn


def _read_batch(sqs, url: str, into: dict) -> None:
    """One long poll; records each delivered tag under the rule that delivered it."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", []):
        doc = json.loads(msg["Body"])
        into.setdefault(doc["via"], set()).add(doc["tag"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A `[null]` leaf two levels deep, ANDed with a sibling key, delivers events whose leaf is null
    (also inside an object array) and the sibling matches; a null parent or missing leaf does not.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-null-values.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.nullleaf.")
    pattern = {"source": [source], "detail": _PATTERN_DETAIL}

    for case, fields, want in _CASES:
        got = _verdict(events, ctx, pattern, source, {"tag": "probe", **fields})
        assert got is want, f"TestEventPattern on {case!r} ({fields!r}) returned {got!r}, expected {want}"

    bus = ctx.unique_name("sim2real-nullleaf-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-nullleaf-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The source-only rule proves each event reached the bus; what the leaf rule lacks it withheld.
    leaf_arn = _queue_rule(ctx, events, bus, "leaf", pattern, queue_arn)
    all_arn = _queue_rule(ctx, events, bus, "all", {"source": [source]}, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": [leaf_arn, all_arn]}}}],
    })})

    tag_of = {case: ctx.unique_name(f"{case}-") for case, _, _ in _CASES}
    put = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "payment-reviewed",
         "Detail": json.dumps({"tag": tag_of[case], **fields})}
        for case, fields, _ in _CASES
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    every = set(tag_of.values())
    matched = {tag_of[case] for case, _, want in _CASES if want}
    seen: dict = {}
    began = time.monotonic()
    while not (every <= seen.get("all", set()) and matched <= seen.get("leaf", set())):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only rule had {sorted(seen.get('all', set()))!r} of "
            f"{sorted(every)!r} and the null-leaf rule {sorted(seen.get('leaf', set()))!r} of "
            f"{sorted(matched)!r}"
        )
        _read_batch(sqs, url, seen)
    # Read on for three times the observed delivery time, so a late wrong delivery shows.
    settle = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < settle:
        _read_batch(sqs, url, seen)

    assert seen.get("leaf") == matched, (
        f"the null-leaf rule delivered {sorted(seen.get('leaf', set()))!r}; the events it matches "
        f"are {sorted(matched)!r}"
    )
    assert seen.get("all") == every, (
        f"the source-only rule delivered {sorted(seen.get('all', set()))!r}, expected {sorted(every)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
