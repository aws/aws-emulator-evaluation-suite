"""empty-string-rule-delivers-only-events-whose-value-or-an-element-is-the-empty-string."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-string-rule-delivers-only-events-whose-value-or-an-element-is-the-empty-string"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

_ABSENT = object()

# (case, value of detail.note, does {"note": [""]} match)
_CASES = [
    ("empty-string", "", True),
    ("array-holding-empty-string", ["kept", ""], True),
    ("single-space", " ", False),
    ("null-value", None, False),
    ("empty-array", [], False),
    ("number-zero", 0, False),
    ("boolean-false", False, False),
    ("field-absent", _ABSENT, False),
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


def _detail(tag: str, value) -> dict:
    body = {"tag": tag}
    if value is not _ABSENT:
        body["note"] = value
    return body


def _verdict(events, ctx, pattern: dict, source: str, detail: dict) -> bool:
    """TestEventPattern's answer for ``detail`` inside a complete envelope."""
    envelope = {
        "version": "0", "id": "7c6b5a49-3827-4165-a4b3-c2d1e0f9a8b7", "detail-type": "memo-filed",
        "source": source, "account": ctx.account, "time": "2024-02-29T23:59:59Z",
        "region": ctx.region, "resources": [], "detail": detail,
    }
    return events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(envelope))["Result"]


def _wire_rule(ctx, events, bus: str, label: str, pattern: dict, queue_arn: str) -> str:
    """A rule on ``bus`` delivering ``{"via": label, "tag": <detail.tag>}`` to the queue."""
    rule = ctx.unique_name(f"sim2real-emptystr-{label}-")
    arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "memo-sink", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": {"t": "$.detail.tag"},
                             "InputTemplate": '{"via": "' + label + '", "tag": <t>}'},
    }])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["memo-sink"]),
        "ResourceNotFoundException"))
    return arn


def _gather(sqs, url: str, into: dict) -> None:
    """One long poll; records each delivered tag under the rule that delivered it."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", []):
        doc = json.loads(msg["Body"])
        into.setdefault(doc["via"], set()).add(doc["tag"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A `[""]` pattern matches an empty-string value and an array holding one, never a space,
    null, an empty array, zero, false or an absent field; a live rule delivers the same set.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-null-values.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.emptystr.")
    pattern = {"source": [source], "detail": {"note": [""]}}

    for case, value, want in _CASES:
        got = _verdict(events, ctx, pattern, source, _detail("probe", value))
        assert got is want, f"TestEventPattern on {case!r} ({value!r}) returned {got!r}, expected {want}"

    bus = ctx.unique_name("sim2real-emptystr-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-emptystr-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The source-only rule sees every event, so a tag it carries and the empty-string rule lacks
    # was withheld by the pattern itself.
    empty_arn = _wire_rule(ctx, events, bus, "empty", pattern, queue_arn)
    all_arn = _wire_rule(ctx, events, bus, "all", {"source": [source]}, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": [empty_arn, all_arn]}}}],
    })})

    tag_of = {case: ctx.unique_name(f"{case}-") for case, _, _ in _CASES}
    put = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "memo-filed",
         "Detail": json.dumps(_detail(tag_of[case], value))}
        for case, value, _ in _CASES
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    every = set(tag_of.values())
    matching = {tag_of[case] for case, _, want in _CASES if want}
    seen: dict = {}
    began = time.monotonic()
    while not (every <= seen.get("all", set()) and matching <= seen.get("empty", set())):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only rule had {sorted(seen.get('all', set()))!r} of "
            f"{sorted(every)!r} and the empty-string rule {sorted(seen.get('empty', set()))!r} "
            f"of {sorted(matching)!r}"
        )
        _gather(sqs, url, seen)
    # Read on for three times the observed delivery time, so a late wrong delivery shows.
    settle = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < settle:
        _gather(sqs, url, seen)

    assert seen.get("empty") == matching, (
        f"the empty-string rule delivered {sorted(seen.get('empty', set()))!r}; the events it "
        f"matches are {sorted(matching)!r}"
    )
    assert seen.get("all") == every, (
        f"the source-only rule delivered {sorted(seen.get('all', set()))!r}, expected {sorted(every)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
