"""numeric-equals-never-delivers-a-string-null-or-boolean-and-spans-every-number-spelling."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "numeric-equals-never-delivers-a-string-null-or-boolean-and-spans-every-number-spelling"
GROUP = "event-pattern"
SERVICES = ["events"]

# case -> (raw JSON text of detail.n, expected verdict for numeric "=" 7). Numbers are compared
# as doubles, so every spelling of seven matches; a string, null, boolean or object never does,
# and an array matches when one numeric element does.
_CASES = {
    "integer": ("7", True),
    "decimal": ("7.0", True),
    "exponent": ("7e0", True),
    "scaled-exponent": ("0.7E1", True),
    "negative-exponent": ("70e-1", True),
    "number-array": ("[3, 7]", True),
    "next-double-up": ("7.000000000000001", False),
    "string": ('"7"', False),
    "string-array": ('["7"]', False),
    "null": ("null", False),
    "boolean": ("true", False),
    "object": ('{"n": 7}', False),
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


def _detail_text(case: str) -> str:
    """The detail object as raw JSON, so each number keeps the spelling under test."""
    return '{"case": "%s", "n": %s}' % (case, _CASES[case][0])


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
    """numeric "=" 7 delivers every JSON spelling of seven (7.0, 7e0, 0.7E1, an array holding 7)
    and never a string "7", null, boolean, object or the next double above seven.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bus = ctx.unique_name("sim2real-numtype-")
    source = f"sim2real.{bus}"

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=bus, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = json.dumps({"source": [source], "detail": {"n": [{"numeric": ["=", 7]}]}})
    rule_arn = events.put_rule(Name=bus, EventBusName=bus, EventPattern=pattern,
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
        head = json.dumps({
            "id": "2f0c6a43-8d1e-4b5a-9c7f-3e4d5a6b7c8d", "detail-type": "NumericProbe",
            "source": source, "account": ctx.account, "time": "2024-03-01T12:00:00Z",
            "region": ctx.region, "resources": [],
        })
        event = head[:-1] + ', "detail": ' + _detail_text(case) + "}"
        if events.test_event_pattern(EventPattern=pattern, Event=event)["Result"]:
            tep_hits.add(case)
    assert tep_hits == want, (
        f"TestEventPattern matched {sorted(tep_hits)!r}, expected only {sorted(want)!r}"
    )

    # PutEvents takes at most 10 entries per call.
    names = list(_CASES)
    for batch in (names[:6], names[6:]):
        sent = events.put_events(Entries=[
            {"Source": source, "DetailType": "NumericProbe", "EventBusName": bus,
             "Detail": _detail_text(case)}
            for case in batch
        ])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The numeric cases are the positive control; after they arrive the queue is read for three
    # times their latency so a late delivery of a non-numeric case is caught.
    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 60))
    while not want <= set(seen):
        seen.extend(_received(sqs, url, source))
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(set(seen))!r} of the numeric cases {sorted(want)!r} arrived"
            )
    hold_until = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        seen.extend(_received(sqs, url, source))

    stray = sorted(set(seen) - want)
    assert stray == [], f"values other than the number seven were delivered: {stray!r}"
    assert set(seen) == want, f"the queue received {sorted(set(seen))!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
