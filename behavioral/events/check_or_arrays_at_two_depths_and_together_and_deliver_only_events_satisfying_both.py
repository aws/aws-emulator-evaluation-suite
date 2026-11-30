"""or-arrays-at-two-depths-and-together-and-deliver-only-events-satisfying-both."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "or-arrays-at-two-depths-and-together-and-deliver-only-events-satisfying-both"
GROUP = "event-pattern"
SERVICES = ["events"]

# case -> (detail-type, detail, expected). The top-level $or wants detail-type "Alpha" or no
# detail.flag; the $or inside detail wants n > 10 or ip inside 10.0.0.0/8. Both must hold.
_CASES = {
    "alpha-number": ("Alpha", {"n": 11}, True),
    "alpha-address": ("Alpha", {"ip": "10.1.2.3"}, True),
    "beta-unflagged-number": ("Beta", {"n": 11}, True),
    "alpha-both-inner": ("Alpha", {"n": 50, "ip": "10.9.9.9"}, True),
    "beta-flagged-number": ("Beta", {"flag": "on", "n": 11}, False),
    "alpha-neither-inner": ("Alpha", {"n": 5, "ip": "192.0.2.1"}, False),
    "beta-flagged-address": ("Beta", {"flag": "on", "ip": "10.0.0.1"}, False),
    "beta-unflagged-neither": ("Beta", {"n": 10}, False),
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A top-level $or and a $or inside detail are ANDed: an event is delivered only when one
    branch of each holds, and TestEventPattern agrees for every combination.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bus = ctx.unique_name("sim2real-ortwo-")
    source = f"sim2real.{bus}"

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=bus, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = json.dumps({
        "source": [source],
        "$or": [
            {"detail-type": ["Alpha"]},
            {"detail": {"flag": [{"exists": False}]}},
        ],
        "detail": {
            "$or": [
                {"n": [{"numeric": [">", 10]}]},
                {"ip": [{"cidr": "10.0.0.0/8"}]},
            ],
        },
    })
    rule_arn = events.put_rule(Name=bus, EventBusName=bus, EventPattern=pattern,
                               Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, bus, bus), "ResourceNotFoundException"))

    stored = events.describe_rule(Name=bus, EventBusName=bus)["EventPattern"]
    assert json.loads(stored) == json.loads(pattern), (
        f"DescribeRule returned a different pattern: {stored!r}"
    )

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

    want = {case for case, (_, _, hit) in _CASES.items() if hit}
    tep_hits = set()
    for case, (detail_type, detail, _) in _CASES.items():
        event = {
            "id": "9b3e1f20-5a4c-4d7e-8f6a-0c2b1d3e4f5a", "detail-type": detail_type,
            "source": source, "account": ctx.account, "time": "2024-03-01T12:00:00Z",
            "region": ctx.region, "resources": [], "detail": {"case": case, **detail},
        }
        if events.test_event_pattern(EventPattern=pattern, Event=json.dumps(event))["Result"]:
            tep_hits.add(case)
    assert tep_hits == want, (
        f"TestEventPattern matched {sorted(tep_hits)!r}, expected {sorted(want)!r}"
    )

    sent = events.put_events(Entries=[
        {"Source": source, "DetailType": detail_type, "EventBusName": bus,
         "Detail": json.dumps({"case": case, **detail})}
        for case, (detail_type, detail, _) in _CASES.items()
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The matching cases are the positive control; after they arrive the queue is read for three
    # times their latency so a late delivery of a non-matching case is caught.
    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 60))
    while not want <= set(seen):
        seen.extend(_received(sqs, url, source))
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(set(seen))!r} of the matching cases {sorted(want)!r} arrived"
            )
    hold_until = time.monotonic() + max(10.0, 3 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        seen.extend(_received(sqs, url, source))

    stray = sorted(set(seen) - want)
    assert stray == [], f"events failing one of the two $or arrays were delivered: {stray!r}"
    assert set(seen) == want, f"the queue received {sorted(set(seen))!r}, expected {sorted(want)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
