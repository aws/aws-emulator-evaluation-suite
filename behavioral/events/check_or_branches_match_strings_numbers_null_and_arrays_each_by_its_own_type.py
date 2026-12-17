"""or-branches-match-strings-numbers-null-and-arrays-each-by-its-own-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-branches-match-strings-numbers-null-and-arrays-each-by-its-own-type"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

_SQS_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_FIELD = "tier"
_OPERAND = {"$or": [{"tier": ["gold"]}, {"level": [5]}, {"owner": [None]}]}

# (label, detail fields beside the marker, whether the pattern matches)
_CASES = [
    ("string-branch", {_FIELD: "gold"}, True),
    ("string-branch-in-array", {_FIELD: ["silver", "gold"]}, True),
    ("number-branch", {"level": 5}, True),
    ("number-branch-as-decimal", {"level": 5.0}, True),
    ("number-branch-in-array", {"level": [1, 5]}, True),
    ("null-branch", {"owner": None}, True),
    ("null-branch-in-array", {"owner": [None]}, True),
    ("second-branch-only", {_FIELD: "silver", "level": 5}, True),
    ("string-branch-other-case", {_FIELD: "GOLD"}, False),
    ("number-branch-as-string", {"level": "5"}, False),
    ("null-branch-as-string", {"owner": "null"}, False),
    ("null-branch-absent", {"region": "west"}, False),
    ("no-branch", {_FIELD: "silver", "level": 6}, False),
]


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


def _pattern(source: str) -> dict:
    return {"source": [source], "detail": _OPERAND}


def _test_envelope(ctx, source: str, fields: dict) -> str:
    """An event carrying every field TestEventPattern requires, with ``fields`` as its detail."""
    return json.dumps({
        "version": "0", "id": "3f1c9a52-7d0e-4b8a-9c61-2e5d4f7a8b90", "detail-type": "sim2real-account-graded",
        "source": source, "account": ctx.account, "region": ctx.region,
        "time": "2026-02-03T04:05:06Z", "resources": [], "detail": fields,
    })


def _sink(ctx, sqs, role: str) -> tuple[str, str]:
    """A queue of the check's own; returns its URL and ARN."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-orty-{role}-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_SQS_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, bus: str, pattern: dict, url: str, queue_arn: str) -> None:
    """A rule on ``bus`` sending what ``pattern`` matches to the queue, which admits only it."""
    rule = ctx.unique_name("sim2real-orty-rule-")
    rule_arn = events.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
        "ResourceNotFoundException"))


def _markers(sqs, url: str) -> set:
    """The markers of the events one receive returns; a redelivered copy adds nothing new."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    return {json.loads(m["Body"])["detail"]["marker"] for m in got.get("Messages", [])}


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A `$or` delivers an event any one branch matches, each branch comparing a string, number
    or null by type and across array elements, and withholds one no branch matches.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.orty.")
    pattern = _pattern(source)

    for label, fields, want in _CASES:
        got = events.test_event_pattern(
            EventPattern=json.dumps(pattern), Event=_test_envelope(ctx, source, fields))["Result"]
        assert got is want, (
            f"TestEventPattern of {_OPERAND!r} on {label} {fields!r}: expected {want}, got {got!r}"
        )

    bus = ctx.unique_name("sim2real-orty-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    matched_url, matched_arn = _sink(ctx, sqs, "match")
    every_url, every_arn = _sink(ctx, sqs, "every")
    _route(ctx, events, sqs, bus, pattern, matched_url, matched_arn)
    # The twin names only the source, so it receives every event the check sends.
    _route(ctx, events, sqs, bus, {"source": [source]}, every_url, every_arn)

    marker_of = {label: ctx.unique_name(f"{label}-") for label, _, _ in _CASES}
    entries = [
        {"EventBusName": bus, "Source": source, "DetailType": "sim2real-account-graded",
         "Detail": json.dumps({**fields, "marker": marker_of[label]})}
        for label, fields, _ in _CASES
    ]
    for start in range(0, len(entries), 10):
        sent = events.put_events(Entries=entries[start:start + 10])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused an entry: {sent['Entries']!r}"

    sent_all = set(marker_of.values())
    want_matched = {marker_of[label] for label, _, want in _CASES if want}
    everything: set = set()
    matched: set = set()
    began = time.monotonic()
    while not (sent_all <= everything and want_matched <= matched):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only rule had delivered {len(everything & sent_all)} of "
            f"{len(sent_all)} events and the pattern rule {len(matched & want_matched)} of "
            f"{len(want_matched)}; missing from the pattern rule: "
            f"{sorted(lbl for lbl, m in marker_of.items() if m in want_matched - matched)!r}"
        )
        everything |= _markers(sqs, every_url)
        matched |= _markers(sqs, matched_url)
    latency = time.monotonic() - began

    # A wrongly matched event lands within the latency the twin showed; hold three times that.
    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        matched |= _markers(sqs, matched_url)
    wrong = sorted(lbl for lbl, m in marker_of.items() if m in matched - want_matched)
    assert wrong == [], f"the pattern rule delivered events its pattern does not match: {wrong!r}"
    assert matched == want_matched, (
        f"the pattern rule delivered {len(matched)} events, expected {len(want_matched)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
