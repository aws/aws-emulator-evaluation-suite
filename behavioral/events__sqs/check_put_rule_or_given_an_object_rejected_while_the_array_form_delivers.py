"""put-rule-or-given-an-object-rejected-while-the-array-form-delivers."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-or-given-an-object-rejected-while-the-array-form-delivers"
GROUP = "event-pattern"
SERVICES = ["events", "sqs"]

QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"
REASON = "It must be an Array followed with $or."
TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _read_rule(events, name: str, bus: str) -> dict:
    """DescribeRule for a rule just put, retried while it is not yet visible (at most 10 reads)."""
    for attempt in range(10):
        try:
            return events.describe_rule(Name=name, EventBusName=bus)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))
    raise AssertionError(f"rule {name!r} never became visible")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutRule refuses a pattern whose `$or` is an object rather than an array and stores no rule;
    the same branches given as an array are stored and deliver an event matching one branch.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.orob.")
    branches = [{"detail": {"tier": ["gold"]}}, {"detail": {"region-code": ["eu"]}}]

    bus = ctx.unique_name("sim2real-orob-bus-")
    events.create_event_bus(Name=bus, Tags=TAGS)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    bad = ctx.unique_name("sim2real-orob-obj-")
    bad_pattern = json.dumps({"source": [source], "$or": {"a": branches[0], "b": branches[1]}})
    # Registered before the call so a rule wrongly accepted is still removed.
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=bad, EventBusName=bus),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: events.put_rule(Name=bad, EventBusName=bus, EventPattern=bad_pattern,
                                           State="ENABLED", Tags=TAGS))
    # The parser reports the column just past the brace that opens the $or object.
    column = bad_pattern.index('"$or": {') + len('"$or": ') + 2
    expected = ("InvalidEventPatternException",
                f"Event pattern is not valid. Reason: {REASON}\n at [Source: (String)\"{bad_pattern}\";"
                f" line: 1, column: {column}]")
    assert got == expected, f"PutRule with an object $or answered {got!r}, not {expected!r}"
    missing = _refusal(lambda: events.describe_rule(Name=bad, EventBusName=bus))
    want_missing = ("ResourceNotFoundException", f"Rule {bad} does not exist on EventBus {bus}.")
    assert missing == want_missing, f"after the refusal DescribeRule answered {missing!r}"

    queue = ctx.unique_name("sim2real-orob-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), QUEUE_GONE))
    assert re.fullmatch(rf"https?://\S+/{ctx.account}/{re.escape(queue)}", url), (
        f"CreateQueue returned a URL that does not end in the account and queue name: {url!r}"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}",
                        queue_arn), f"the queue's QueueArn has an unexpected shape: {queue_arn!r}"

    good = ctx.unique_name("sim2real-orob-arr-")
    good_pattern = json.dumps({"source": [source], "$or": branches})
    rule_arn = events.put_rule(Name=good, EventBusName=bus, EventPattern=good_pattern,
                               State="ENABLED", Tags=TAGS)["RuleArn"]
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/"
                        rf"{re.escape(bus)}/{re.escape(good)}", rule_arn), (
        f"PutRule returned a RuleArn with an unexpected shape: {rule_arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=good, EventBusName=bus),
                             "ResourceNotFoundException"))
    stored = _read_rule(events, good, bus)
    assert json.loads(stored["EventPattern"]) == json.loads(good_pattern), (
        f"the array-form rule reads back as {stored['EventPattern']!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=good, EventBusName=bus, Targets=[{"Id": "q", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=good, EventBusName=bus, Ids=["q"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"PutTargets refused the queue: {put['FailedEntries']!r}"

    marker = ctx.unique_name("ord-")
    sent = events.put_events(Entries=[{
        "EventBusName": bus, "Source": source, "DetailType": "Order",
        "Detail": json.dumps({"order": marker, "tier": "silver", "region-code": "eu"})}])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused the entry: {sent['Entries']!r}"

    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(240.0, left - 90.0))
    orders: set = set()
    while marker not in orders:
        assert time.monotonic() < deadline, (
            f"the array-form $or rule delivered no event matching its second branch; got {orders!r}"
        )
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                       VisibilityTimeout=120).get("Messages", []):
            body = json.loads(msg["Body"])
            orders.add(body["detail"]["order"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            assert body["source"] == source, f"the queue received an event from {body['source']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
