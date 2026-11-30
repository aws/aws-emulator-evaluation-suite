"""list-targets-by-rule-limit-above-one-hundred-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-targets-by-rule-limit-above-one-hundred-rejected"
GROUP = "list-limits"
SERVICES = ["events"]

_TARGET_ID = "parked-queue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTargetsByRule accepts a Limit of 100 and refuses 101 with a validation error, and the
    refusal leaves the rule's target listed unchanged.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-ltlimit-bus-")
    rule = ctx.unique_name("sim2real-ltlimit-rule-")
    queue = ctx.unique_name("sim2real-ltlimit-q-")

    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule_arn = ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern='{"source": ["sim2real.never-sent"]}',
        State="DISABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})

    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": _TARGET_ID, "Arn": queue_arn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntryCount']!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=[_TARGET_ID]),
            "ResourceNotFoundException",
        )
    )

    at_limit = ev.list_targets_by_rule(Rule=rule, EventBusName=bus, Limit=100)
    listed = [(t["Id"], t["Arn"]) for t in at_limit["Targets"]]
    assert listed == [(_TARGET_ID, queue_arn)], f"Limit=100 listed {listed!r}, expected the one target"

    got = _refusal(lambda: ev.list_targets_by_rule(Rule=rule, EventBusName=bus, Limit=101))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    ), f"Limit=101 gave {got!r}"

    after = [(t["Id"], t["Arn"]) for t in ev.list_targets_by_rule(Rule=rule, EventBusName=bus)["Targets"]]
    assert after == [(_TARGET_ID, queue_arn)], f"after the refusal the rule lists {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
