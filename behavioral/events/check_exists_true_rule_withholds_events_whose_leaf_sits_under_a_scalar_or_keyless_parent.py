"""exists-true-rule-withholds-events-whose-leaf-sits-under-a-scalar-or-keyless-parent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exists-true-rule-withholds-events-whose-leaf-sits-under-a-scalar-or-keyless-parent"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# (label, detail object, does `detail.order.id exists:true` match)
_CASES = [
    ("parent-absent", {}, False),
    ("parent-is-a-string", {"order": "A-17"}, False),
    ("parent-is-a-number", {"order": 17}, False),
    ("parent-object-without-the-key", {"order": {"ref": "A-17"}}, False),
    ("leaf-present", {"order": {"id": "A-17"}}, True),
]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _envelope(ctx, source: str, detail: dict) -> str:
    """A full event envelope as TestEventPattern requires it."""
    return json.dumps({
        "version": "0", "id": "6a7e8feb-b491-4cf7-a9f1-bf3703467718",
        "detail-type": "sim2real-exists-probe", "source": source, "account": ctx.account,
        "time": "2025-03-04T05:06:07Z", "region": ctx.region, "resources": [],
        "detail": detail,
    })


def _routed_rule(ctx, events, bus: str, pattern: dict, queue_arn: str, route: str) -> str:
    """A rule on ``bus`` whose target labels each delivery with ``route`` and the event's marker."""
    name = ctx.unique_name(f"sim2real-exists-{route}-")
    arn = events.put_rule(
        Name=name, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, EventBusName=bus),
                             "ResourceNotFoundException"))
    put = events.put_targets(Rule=name, EventBusName=bus, Targets=[{
        "Id": "labelled-queue", "Arn": queue_arn,
        "InputTransformer": {
            "InputPathsMap": {"m": "$.detail.marker"},
            "InputTemplate": '{"route": "' + route + '", "marker": <m>}',
        },
    }])
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue target: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=name, EventBusName=bus, Ids=["labelled-queue"]),
        "ResourceNotFoundException"))
    return arn


def _receive(sqs, url: str) -> list:
    """One long poll; returns (route, marker) pairs and deletes what it read."""
    got = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        body = json.loads(msg["Body"])
        got.append((body["route"], body["marker"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A leaf `exists: true` pattern withholds every event whose parent is absent, a scalar or an
    object without the key, and both TestEventPattern and a live rule deliver only the leaf.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.exists.")
    pattern = {"source": [source], "detail": {"order": {"id": [{"exists": True}]}}}

    for label, detail, want in _CASES:
        got = events.test_event_pattern(
            EventPattern=json.dumps(pattern), Event=_envelope(ctx, source, detail))["Result"]
        assert got is want, f"TestEventPattern for {label!r} ({detail!r}): expected {want}, got {got!r}"

    bus = ctx.unique_name("sim2real-exists-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-exists-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # The source-only twin sees every entry, so a withheld marker is the pattern's verdict.
    filtered_arn = _routed_rule(ctx, events, bus, pattern, queue_arn, "filtered")
    control_arn = _routed_rule(ctx, events, bus, {"source": [source]}, queue_arn, "control")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": [filtered_arn, control_arn]}},
        }],
    })})

    markers = {label: ctx.unique_name(f"{label}-") for label, _, _ in _CASES}
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "sim2real-exists-probe",
         "Detail": json.dumps({**detail, "marker": markers[label]})}
        for label, detail, _ in _CASES
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused an entry: {sent['Entries']!r}"

    everything = set(markers.values())
    expected = {markers[label] for label, _, want in _CASES if want}
    control: set = set()
    filtered: set = set()
    start = time.monotonic()
    while not (everything <= control and expected <= filtered):
        assert time.monotonic() - start < 120, (
            f"within 120 s the catch-all route delivered {sorted(control)!r} of {sorted(everything)!r} "
            f"and the exists route {sorted(filtered)!r} of {sorted(expected)!r}"
        )
        for route, marker in _receive(sqs, url):
            (control if route == "control" else filtered).add(marker)
    # Keep reading until three times the delivery latency has passed, so a late wrong one is caught.
    hold_until = time.monotonic() + max(10.0, 2.0 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        for route, marker in _receive(sqs, url):
            (control if route == "control" else filtered).add(marker)

    # The queue itself must hold nothing either: no withheld event waits visible or in flight.
    counts_deadline = time.monotonic() + 60
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
            "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
        if all(value == "0" for value in counts.values()) or time.monotonic() > counts_deadline:
            break
        for route, marker in _receive(sqs, url):
            (control if route == "control" else filtered).add(marker)
    assert counts == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}, (
        f"after every delivery was read the queue still reports {counts!r}"
    )
    assert filtered == expected, (
        f"the exists:true rule delivered {sorted(filtered)!r}; only the leaf-present event "
        f"{sorted(expected)!r} satisfies it"
    )
    assert control == everything, f"the catch-all route delivered {sorted(control)!r}, expected {sorted(everything)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
