"""input-template-placeholder-is-never-rendered-as-an-object-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "input-template-placeholder-is-never-rendered-as-an-object-key"
GROUP = "input-transformer"
SERVICES = ['events', 'sqs']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, prefix: str) -> tuple[str, str]:
    """(url, arn) of a new queue that EventBridge in this account may send to."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arn,
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})})
    return url, arn


def _receive(ctx, url: str, *, want: int, budget_s: float) -> list[str]:
    """Message bodies read from ``url`` until ``want`` arrived or ``budget_s`` ran out."""
    sqs = ctx.client("sqs")
    out: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(out) < want and time.monotonic() < deadline:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=2).get("Messages", []):
            out.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _rule(ctx, events, pattern: dict) -> tuple[str, str]:
    """(name, arn) of a new default-bus rule; its cleanup removes its targets first."""
    name = ctx.unique_name("sim2real-behav-rule-")
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), State="ENABLED",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]

    def _delete() -> None:
        ids = [t["Id"] for t in events.list_targets_by_rule(Rule=name)["Targets"]]
        if ids:
            events.remove_targets(Rule=name, Ids=ids)
        events.delete_rule(Name=name)

    ctx.on_cleanup(_teardown(_delete, "ResourceNotFoundException"))
    return name, arn


def expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``; raise on an unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {(code, message)!r}, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses an InputTemplate whose placeholder sits in a JSON object-key position
    with ValidationException, and installs no target; the same placeholder used as a value on the
    same rule is accepted and delivers.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_InputTransformer.html
    """
    events = ctx.client("events")
    url, arn = _queue(ctx, "sim2real-behav-q-")
    source = ctx.unique_name("sim2real.tmplkey.")
    rule, _ = _rule(ctx, events, {"source": [source]})

    # Positive control on the same rule and queue: a placeholder used as a value.
    ok = events.put_targets(Rule=rule, Targets=[{"Id": "value", "Arn": arn, "InputTransformer": {
        "InputPathsMap": {"k": "$.detail.k"}, "InputTemplate": '{"tenant": <k>}'}}])
    assert ok["FailedEntryCount"] == 0, f"PutTargets refused the value template: {ok['FailedEntries']!r}"

    tenant = ctx.unique_name("tenant-")
    bodies: list[str] = []
    deadline = time.monotonic() + 120
    while not any(json.loads(b).get("tenant") == tenant for b in bodies) and time.monotonic() < deadline:
        sent = events.put_events(Entries=[{"Source": source, "DetailType": "sim2real-template",
                                           "Detail": json.dumps({"k": tenant})}])
        assert sent["FailedEntryCount"] == 0, f"PutEvents refused the entry: {sent['Entries']!r}"
        bodies += _receive(ctx, url, want=1, budget_s=15)
    assert any(json.loads(b).get("tenant") == tenant for b in bodies), (
        f"the value-template target never delivered {tenant!r}; bodies {bodies!r}"
    )

    # Break exactly one thing: the same placeholder, moved into the object-key position.
    # EventBridge validates a template by substituting each placeholder with the literal text
    # "null" and parsing the result as JSON; here that substitution itself is invalid JSON.
    key_template = '{<k>: "v"}'
    rendered = key_template.replace("<k>", "null")
    column = rendered.index("null") + 1
    _KEY_POSITION_REFUSAL = (
        "ValidationException",
        f'Invalid InputTemplate for target key : [Source: (String)"{rendered}"; '
        f'line: 1, column: {column}].',
    )
    expect_error(
        lambda: events.put_targets(Rule=rule, Targets=[{"Id": "key", "Arn": arn, "InputTransformer": {
            "InputPathsMap": {"k": "$.detail.k"}, "InputTemplate": key_template}}]),
        *_KEY_POSITION_REFUSAL,
    )

    # Independent read: the refused call installed no "key" target; "value" is still the only one.
    target_ids = sorted(t["Id"] for t in events.list_targets_by_rule(Rule=rule)["Targets"])
    assert target_ids == ["value"], (
        f"the refused PutTargets must install no target, got target ids {target_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
