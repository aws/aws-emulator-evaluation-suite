"""null-rule-withholds-string-number-boolean-and-empty-forms-and-delivers-null-and-arrays-holding-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "null-rule-withholds-string-number-boolean-and-empty-forms-and-delivers-null-and-arrays-holding-it"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

_ABSENT = object()

# (case, value of detail.owner, does {"owner": [null]} match)
_CASES = [
    ("json-null", None, True),
    ("array-holding-null", ["ops", None], True),
    ("the-word-null", "null", False),
    ("empty-string", "", False),
    ("number-zero", 0, False),
    ("boolean-false", False, False),
    ("empty-array", [], False),
    ("empty-object", {}, False),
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
        body["owner"] = value
    return body


def _verdict(events, ctx, pattern: dict, source: str, detail: dict) -> bool:
    """TestEventPattern's answer for ``detail`` inside a complete envelope."""
    envelope = {
        "account": ctx.account, "region": ctx.region, "source": source, "version": "0",
        "id": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "detail-type": "ticket-assigned",
        "time": "2022-08-17T04:05:06Z", "resources": [], "detail": detail,
    }
    return events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(envelope))["Result"]


def _deliver_to(ctx, events, bus: str, label: str, pattern: dict, queue_arn: str) -> str:
    """A rule on ``bus`` that sends ``{"via": label, "tag": <detail.tag>}`` to the queue."""
    rule = ctx.unique_name(f"sim2real-nulltype-{label}-")
    arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "ticket-sink", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": {"t": "$.detail.tag"},
                             "InputTemplate": '{"via": "' + label + '", "tag": <t>}'},
    }])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["ticket-sink"]),
        "ResourceNotFoundException"))
    return arn


def _drain_once(sqs, url: str, into: dict) -> None:
    """One long poll; records each delivered tag under the rule that delivered it."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", []):
        doc = json.loads(msg["Body"])
        into.setdefault(doc["via"], set()).add(doc["tag"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `[null]` pattern matches JSON null and an array holding null, never the string "null",
    an empty string, zero, false, an empty array or object, or an absent field; a live rule agrees.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-event-patterns-null-values.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.nulltype.")
    pattern = {"source": [source], "detail": {"owner": [None]}}

    for case, value, want in _CASES:
        got = _verdict(events, ctx, pattern, source, _detail("probe", value))
        assert got is want, f"TestEventPattern on {case!r} ({value!r}) returned {got!r}, expected {want}"

    bus = ctx.unique_name("sim2real-nulltype-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-nulltype-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # Every tag the source-only rule delivers reached the bus; one the null rule lacks was
    # withheld by the pattern.
    null_arn = _deliver_to(ctx, events, bus, "null", pattern, queue_arn)
    all_arn = _deliver_to(ctx, events, bus, "all", {"source": [source]}, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": [null_arn, all_arn]}}}],
    })})

    tag_of = {case: ctx.unique_name(f"{case}-") for case, _, _ in _CASES}
    put = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "ticket-assigned",
         "Detail": json.dumps(_detail(tag_of[case], value))}
        for case, value, _ in _CASES
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    every = set(tag_of.values())
    nulls = {tag_of[case] for case, _, want in _CASES if want}
    seen: dict = {}
    began = time.monotonic()
    while not (every <= seen.get("all", set()) and nulls <= seen.get("null", set())):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only rule had {sorted(seen.get('all', set()))!r} of "
            f"{sorted(every)!r} and the null rule {sorted(seen.get('null', set()))!r} of {sorted(nulls)!r}"
        )
        _drain_once(sqs, url, seen)
    # Hold for three times the observed delivery time, so a late non-null delivery shows.
    settle = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < settle:
        _drain_once(sqs, url, seen)

    leaked = seen.get("null", set()) - nulls
    assert leaked == set(), f"the null rule delivered {sorted(leaked)!r}, whose owner is not null"
    assert seen.get("null") == nulls, (
        f"the null rule delivered {sorted(seen.get('null', set()))!r}, expected {sorted(nulls)!r}"
    )
    assert seen.get("all") == every, (
        f"the source-only rule delivered {sorted(seen.get('all', set()))!r}, expected {sorted(every)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
