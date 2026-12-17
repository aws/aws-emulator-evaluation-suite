"""numeric-range-rule-delivers-events-with-an-in-band-element-of-an-object-array."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-range-rule-delivers-events-with-an-in-band-element-of-an-object-array"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

_ABSENT = object()

# (case, value of detail.lines, does {"lines": {"qty": [numeric > -2.5 and <= 40]}} match)
_CASES = [
    ("closed-upper-bound", [{"qty": 40}], True),
    ("negative-fraction-inside", [{"qty": -2.25}], True),
    ("second-element-inside", [{"qty": 90}, {"qty": 7.5}], True),
    ("single-object-inside", {"qty": 12}, True),
    ("open-lower-bound", [{"qty": -2.5}], False),
    ("just-above-upper", [{"qty": 40.001}], False),
    ("quoted-number", [{"qty": "12"}], False),
    ("leaf-missing", [{"count": 12}], False),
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
        body["lines"] = value
    return body


def _verdict(events, ctx, pattern: dict, source: str, detail: dict) -> bool:
    """TestEventPattern's answer for ``detail`` inside a complete envelope."""
    envelope = {
        "id": "0f1e2d3c-4b5a-4968-8776-655443322110", "version": "0", "source": source,
        "detail-type": "inventory-line", "account": ctx.account, "region": ctx.region,
        "time": "2024-06-01T12:00:00Z", "resources": [], "detail": detail,
    }
    return events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(envelope))["Result"]


def _route(ctx, events, bus: str, label: str, pattern: dict, queue_arn: str) -> str:
    """A rule on ``bus`` whose queue target receives ``{"via": label, "tag": <detail.tag>}``."""
    rule = ctx.unique_name(f"sim2real-numrange-{label}-")
    arn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    added = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "sink", "Arn": queue_arn,
        "InputTransformer": {"InputPathsMap": {"t": "$.detail.tag"},
                             "InputTemplate": '{"via": "' + label + '", "tag": <t>}'},
    }])
    assert added["FailedEntryCount"] == 0, f"PutTargets failed: {added['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"]),
        "ResourceNotFoundException"))
    return arn


def _collect(sqs, url: str, into: dict) -> None:
    """One long poll; files each delivered tag under the route that carried it."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=5).get("Messages", []):
        doc = json.loads(msg["Body"])
        into.setdefault(doc["via"], set()).add(doc["tag"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A numeric range under an array of objects matches when any element's leaf is in the band
    (open lower, closed upper bound) and never a quoted number; a live rule delivers the same set.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.numrange.")
    pattern = {"source": [source],
               "detail": {"lines": {"qty": [{"numeric": [">", -2.5, "<=", 40]}]}}}

    for case, value, want in _CASES:
        got = _verdict(events, ctx, pattern, source, _detail("probe", value))
        assert got is want, f"TestEventPattern on {case!r} ({value!r}) returned {got!r}, expected {want}"

    bus = ctx.unique_name("sim2real-numrange-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-numrange-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The source-only route sees every event, so what the band route lacks is the pattern's call.
    band_arn = _route(ctx, events, bus, "band", pattern, queue_arn)
    all_arn = _route(ctx, events, bus, "all", {"source": [source]}, queue_arn)
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": [band_arn, all_arn]}}}],
    })})

    tags_by_case = {case: ctx.unique_name(f"{case}-") for case, _, _ in _CASES}
    put = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "inventory-line",
         "Detail": json.dumps(_detail(tags_by_case[case], value))}
        for case, value, _ in _CASES
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents failed entries: {put['Entries']!r}"

    every = set(tags_by_case.values())
    inside = {tags_by_case[case] for case, _, want in _CASES if want}
    seen: dict = {}
    began = time.monotonic()
    while not (every <= seen.get("all", set()) and inside <= seen.get("band", set())):
        assert time.monotonic() - began < 150, (
            f"after 150 s the source-only route had {sorted(seen.get('all', set()))!r} of "
            f"{sorted(every)!r} and the band route {sorted(seen.get('band', set()))!r} of {sorted(inside)!r}"
        )
        _collect(sqs, url, seen)
    # Read on for three times the observed delivery time, so a late out-of-band delivery shows.
    settle = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < settle:
        _collect(sqs, url, seen)

    assert seen.get("band") == inside, (
        f"the band rule delivered {sorted(seen.get('band', set()))!r}; in-band events are {sorted(inside)!r}"
    )
    assert seen.get("all") == every, (
        f"the source-only rule delivered {sorted(seen.get('all', set()))!r}, expected {sorted(every)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
