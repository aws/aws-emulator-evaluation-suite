"""or-rule-withholds-events-that-satisfy-no-branch-or-fail-the-key-beside-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-rule-withholds-events-that-satisfy-no-branch-or-fail-the-key-beside-it"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

# detail.tier must be "gold" AND ($or: detail.zone starts with "eu-" OR detail.score >= 90).
_PATTERN_DETAIL = {
    "tier": ["gold"],
    "$or": [{"zone": [{"prefix": "eu-"}]}, {"score": [{"numeric": [">=", 90]}]}],
}

# (case, detail fields besides the tag, does the pattern match)
_CASES = [
    ("zone-branch-only", {"tier": "gold", "zone": "eu-north-1", "score": 12}, True),
    ("score-branch-at-bound", {"tier": "gold", "zone": None, "score": 90}, True),
    ("neither-branch", {"tier": "gold", "zone": "us-east-1", "score": 89.5}, False),
    ("branch-fields-absent", {"tier": "gold"}, False),
    ("both-branches-wrong-key-beside", {"tier": "silver", "zone": "eu-west-1", "score": 99}, False),
    ("case-and-type-near-misses", {"tier": "gold", "zone": "EU-west-1", "score": "95"}, False),
    ("branch-leaf-under-a-list", {"tier": "gold", "zone": ["us-west-2", "ap-south-1"]}, False),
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
        "detail-type": "account-tiered", "source": source, "version": "0",
        "id": "c4b3a291-8f7e-4d6c-9b5a-1e2d3c4b5a69", "account": ctx.account,
        "region": ctx.region, "time": "2023-11-05T08:15:30Z", "resources": [], "detail": detail,
    }
    return events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(envelope))["Result"]


def _rule_into_queue(ctx, events, bus: str, label: str, pattern: dict, queue_arn: str) -> str:
    """A rule on ``bus`` that hands the queue ``{"via": label, "tag": <detail.tag>}``."""
    rule = ctx.unique_name(f"sim2real-orrule-{label}-")
    arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "tier-sink", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": {"t": "$.detail.tag"},
                             "InputTemplate": '{"via": "' + label + '", "tag": <t>}'},
    }])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["tier-sink"]),
        "ResourceNotFoundException"))
    return arn


def _pull(sqs, url: str, into: dict) -> None:
    """One long poll; records each delivered tag under the rule that delivered it."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", []):
        doc = json.loads(msg["Body"])
        into.setdefault(doc["via"], set()).add(doc["tag"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `$or` beside a plain key withholds events that satisfy no branch, miss a branch only by
    case or type, or fail the key beside it; one satisfied branch is enough, on a live rule too.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.orrule.")
    pattern = {"source": [source], "detail": _PATTERN_DETAIL}

    for case, fields, want in _CASES:
        got = _verdict(events, ctx, pattern, source, {"tag": "probe", **fields})
        assert got is want, f"TestEventPattern on {case!r} ({fields!r}) returned {got!r}, expected {want}"

    bus = ctx.unique_name("sim2real-orrule-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-orrule-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The source-only rule is the twin control: every tag it delivers reached the bus, so one the
    # $or rule lacks was withheld by the pattern.
    or_arn = _rule_into_queue(ctx, events, bus, "or", pattern, queue_arn)
    all_arn = _rule_into_queue(ctx, events, bus, "all", {"source": [source]}, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": [or_arn, all_arn]}}}],
    })})

    tag_of = {case: ctx.unique_name(f"{case}-") for case, _, _ in _CASES}
    put = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "account-tiered",
         "Detail": json.dumps({"tag": tag_of[case], **fields})}
        for case, fields, _ in _CASES
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    every = set(tag_of.values())
    satisfied = {tag_of[case] for case, _, want in _CASES if want}
    seen: dict = {}
    began = time.monotonic()
    while not (every <= seen.get("all", set()) and satisfied <= seen.get("or", set())):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only rule had {sorted(seen.get('all', set()))!r} of "
            f"{sorted(every)!r} and the $or rule {sorted(seen.get('or', set()))!r} of {sorted(satisfied)!r}"
        )
        _pull(sqs, url, seen)
    # Hold for three times the observed delivery time, so a late wrongly matched event shows.
    settle = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < settle:
        _pull(sqs, url, seen)

    withheld = every - satisfied
    leaked = seen.get("or", set()) & withheld
    assert leaked == set(), f"the $or rule delivered {sorted(leaked)!r}, which satisfy no branch"
    assert seen.get("or") == satisfied, (
        f"the $or rule delivered {sorted(seen.get('or', set()))!r}, expected {sorted(satisfied)!r}"
    )
    assert seen.get("all") == every, (
        f"the source-only rule delivered {sorted(seen.get('all', set()))!r}, expected {sorted(every)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
