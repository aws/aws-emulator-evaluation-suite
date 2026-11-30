"""wildcard-never-delivers-a-number-null-or-boolean-only-string-values."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-never-delivers-a-number-null-or-boolean-only-string-values"
GROUP = "event-pattern"
SERVICES = ["events"]

_MISSING = object()

# case -> (value of detail.v, expected verdict for the glob "1*"). The glob compares string
# values only; an array matches when one of its string elements does.
_CASES = {
    "string": ("15", True),
    "string-array": ([15, "19"], True),
    "integer": (15, False),
    "decimal": (1.5, False),
    "number-array": ([15, 1.5], False),
    "null": (None, False),
    "boolean": (True, False),
    "object": ({"x": "15"}, False),
    "absent": (_MISSING, False),
    "string-no-lead": ("x1", False),
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rule(events, rule: str, bus: str) -> None:
    events.remove_targets(Rule=rule, EventBusName=bus, Ids=["sink"])
    events.delete_rule(Name=rule, EventBusName=bus)


def _detail(case: str) -> dict:
    value, _ = _CASES[case]
    return {"case": case} if value is _MISSING else {"case": case, "v": value}


def _received(sqs, url: str, source: str) -> list[str]:
    """Cases carried by one receive's messages from ``source``; every message read is deleted."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    cases = []
    for msg in got.get("Messages", []):
        body = json.loads(msg["Body"])
        if body.get("source") == source:
            cases.append(body["detail"]["case"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return cases


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A wildcard operand matches string values only: a number, null, boolean or object at the
    field is never delivered, while a string, or an array holding one, that the glob spans is.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bus = ctx.unique_name("sim2real-wctype-")
    source = f"sim2real.{bus}"

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=bus, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = {"source": [source], "detail": {"v": [{"wildcard": "1*"}]}}
    rule_arn = events.put_rule(Name=bus, EventBusName=bus, EventPattern=json.dumps(pattern),
                               Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, bus, bus), "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=bus, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed: {put['FailedEntries']!r}"

    want = {case for case, (_, hit) in _CASES.items() if hit}
    tep_hits = set()
    for case in _CASES:
        event = {
            "id": "1d5b0c77-4c38-4f0e-9d2e-6c1f2a0e3b11", "detail-type": "TypeProbe",
            "source": source, "account": ctx.account, "time": "2024-03-01T12:00:00Z",
            "region": ctx.region, "resources": [], "detail": _detail(case),
        }
        if events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(event))["Result"]:
            tep_hits.add(case)
    assert tep_hits == want, (
        f"TestEventPattern matched {sorted(tep_hits)!r}, expected only {sorted(want)!r}"
    )

    sent = events.put_events(Entries=[
        {"Source": source, "DetailType": "TypeProbe", "EventBusName": bus,
         "Detail": json.dumps(_detail(case))}
        for case in _CASES
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The string cases are the positive control; after they arrive the queue is read for three
    # times their latency so a late delivery of a non-string case is caught.
    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 60))
    while not want <= set(seen):
        seen.extend(_received(sqs, url, source))
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(set(seen))!r} of the string cases {sorted(want)!r} arrived"
            )
    hold_until = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        seen.extend(_received(sqs, url, source))

    stray = sorted(set(seen) - want)
    assert stray == [], f"non-string values were delivered by a wildcard rule: {stray!r}"
    assert set(seen) == want, f"the queue received {sorted(set(seen))!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
