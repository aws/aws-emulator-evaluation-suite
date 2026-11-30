"""put-targets-query-string-value-with-a-control-character-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-query-string-value-with-a-control-character-rejected"
GROUP = "validation"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _target_ids(ev, rule: str, bus: str) -> list[str]:
    ids: list[str] = []
    for page in ev.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus):
        ids.extend(t["Id"] for t in page["Targets"])
    return sorted(ids)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets refuses a query-string value holding a TAB on its pattern before any target-type rule,
    while the same value holding an LF, which the pattern admits, reaches the target-type refusal.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-qsp-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-qsp-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-qsp-rule-")
    rule_arn = ev.put_rule(Name=rule, EventBusName=bus,
                           EventPattern=json.dumps({"source": ["sim2real.qsp.check"]}),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})

    plain = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "plain", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: ev.remove_targets(Rule=rule, EventBusName=bus,
                                                       Ids=["plain", "newline", "control"]),
                             "ResourceNotFoundException"))
    assert plain["FailedEntryCount"] == 0, f"a plain queue target was not added: {plain!r}"

    newline = _refusal(lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "newline", "Arn": queue_arn,
        "HttpParameters": {"QueryStringParameters": {"mode": "line\nfeed"}}}]))
    assert newline == ("ValidationException",
                         "Parameter(s) HttpParameters not supported for target: newline."), (
        f"a query-string value holding LF on a queue target was answered with {newline!r}"
    )

    control = _refusal(lambda: ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{
        "Id": "control", "Arn": queue_arn,
        "HttpParameters": {"QueryStringParameters": {"mode": "tab\there"}}}]))
    assert control == (
        "ValidationException",
        "1 validation error detected: Value '{mode=tab\there}' at "
        "'targets.1.member.httpParameters.queryStringParameters' failed to satisfy constraint: "
        "Map value must satisfy constraint: [Member must have length less than or equal to 512, "
        "Member must have length greater than or equal to 0, Member must satisfy regular "
        r"expression pattern: [^\x00-\x09\x0B\x0C\x0E-\x1F\x7F]+]",
    ), f"a query-string value holding TAB was answered with {control!r}"

    ids = _target_ids(ev, rule, bus)
    assert ids == ["plain"], f"after both refusals the rule's targets are {ids!r}, expected ['plain']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
