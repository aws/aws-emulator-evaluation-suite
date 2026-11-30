"""wildcard-on-detail-type-and-resources-delivers-only-events-the-glob-spans."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-on-detail-type-and-resources-delivers-only-events-the-glob-spans"
GROUP = "event-pattern"
SERVICES = ["events"]

_GOOD_ARN = "arn:aws:s3:::sim2real-wc/inbox/report.csv"

# case -> (detail-type, resources, expected verdict). The glob is anchored at both ends, a star
# spans any run (empty and "/" included), matching is case-sensitive and an array field matches
# when any element does.
_CASES = {
    "plain": ("Order 42 placed", [_GOOD_ARN], True),
    "empty-run": ("Order  placed", [_GOOD_ARN], True),
    "any-element": ("Order 7 placed",
                    ["arn:aws:sqs:::other", "arn:aws:s3:::sim2real-wc2/inbox/a/b.csv"], True),
    "trailing-text": ("Order 42 placed late", [_GOOD_ARN], False),
    "leading-text": ("Big Order 42 placed", [_GOOD_ARN], False),
    "case-differs": ("order 42 placed", [_GOOD_ARN], False),
    "resource-suffix": ("Order 42 placed", [_GOOD_ARN + ".gz"], False),
    "resource-prefix": ("Order 42 placed", ["copy-of-" + _GOOD_ARN], False),
    "no-resources": ("Order 42 placed", [], False),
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


def _envelope(ctx, source: str, case: str) -> dict:
    detail_type, resources, _ = _CASES[case]
    return {
        "id": "6a7e8feb-b491-4cf7-a9f1-bf3703467718",
        "detail-type": detail_type,
        "source": source,
        "account": ctx.account,
        "time": "2024-03-01T12:00:00Z",
        "region": ctx.region,
        "resources": resources,
        "detail": {"case": case},
    }


def _drain(sqs, url: str, source: str) -> list[str]:
    """Cases carried by the messages one receive returns, deleting each message read."""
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
    """A wildcard on the envelope's detail-type and resources delivers exactly the events its
    anchored, case-sensitive glob spans, and TestEventPattern gives the same verdict for each.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    bus = ctx.unique_name("sim2real-wcenv-")
    source = f"sim2real.{bus}"

    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=bus, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = {
        "source": [source],
        "detail-type": [{"wildcard": "Order * placed"}],
        "resources": [{"wildcard": "arn:aws:s3:::sim2real-*/inbox/*.csv"}],
    }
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

    want = {case for case, (_, _, hit) in _CASES.items() if hit}
    verdicts = {}
    for case in _CASES:
        verdicts[case] = events.test_event_pattern(
            EventPattern=json.dumps(pattern), Event=json.dumps(_envelope(ctx, source, case))
        )["Result"]
    tep_hits = {case for case, hit in verdicts.items() if hit}
    assert tep_hits == want, (
        f"TestEventPattern matched {sorted(tep_hits)!r}, expected {sorted(want)!r}"
    )

    sent = events.put_events(Entries=[
        {"Source": source, "DetailType": dt, "Resources": res, "EventBusName": bus,
         "Detail": json.dumps({"case": case})}
        for case, (dt, res, _) in _CASES.items()
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # Wait for every matching event, then keep reading for three times that latency so a
    # late non-matching delivery is caught.
    seen: list[str] = []
    start = time.monotonic()
    deadline = start + max(30.0, min(180.0, ctx.time_left() - 60))
    while not want <= set(seen):
        seen.extend(_drain(sqs, url, source))
        if time.monotonic() > deadline:
            raise AssertionError(
                f"only {sorted(set(seen))!r} of the matching cases {sorted(want)!r} arrived"
            )
    latency = time.monotonic() - start
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        seen.extend(_drain(sqs, url, source))

    assert set(seen) == want, (
        f"the queue received {sorted(set(seen))!r}; the glob spans only {sorted(want)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
