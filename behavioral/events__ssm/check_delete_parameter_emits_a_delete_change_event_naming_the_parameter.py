"""delete-parameter-emits-a-delete-change-event-naming-the-parameter."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-parameter-emits-a-delete-change-event-naming-the-parameter"
GROUP = "ssm-events"
SERVICES = ["events", "ssm"]

_CHANGE = "Parameter Store Change"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drain(sqs, url: str, seen: dict) -> None:
    """Move every message now on the queue into ``seen``, keyed by event id."""
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1
        ).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            event = json.loads(m["Body"])
            seen[event["id"]] = event
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _collect(ctx, sqs, url: str, seen: dict, want, budget_s: float) -> list:
    """Poll the queue for up to ``budget_s`` until events matching ``want`` arrived."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        _drain(sqs, url, seen)
        hits = [e for e in seen.values() if want(e)]
        if hits or time.monotonic() > deadline:
            return hits
        time.sleep(1)


def _await(ctx, sqs, url: str, seen: dict, want, what: str) -> list:
    """The events matching ``want``; raise naming ``what`` when none arrives."""
    hits = _collect(ctx, sqs, url, seen, want, 150.0)
    if not hits:
        got = sorted((e.get("detail", {}).get("operation"), e.get("detail-type"))
                     for e in seen.values())
        raise AssertionError(f"no {what} event arrived; the queue held {got!r}")
    return hits


def _warm(ctx, ssm, sqs, url, seen, name, description) -> None:
    """Rewrite the parameter until one of its change events reaches the queue.

    A new rule and target can miss the first events while they take effect.
    """
    def mine(event) -> bool:
        return event.get("detail", {}).get("name") == name

    for attempt in range(5):
        if _collect(ctx, sqs, url, seen, mine, 30.0):
            return
        ssm.put_parameter(Name=name, Value=f"rewrite-{attempt}", Type="String",
                          Description=description, Overwrite=True)
    _await(ctx, sqs, url, seen, mine, "Create or Update")


def _op(name: str, operation: str):
    return lambda e: (
        e.get("detail-type") == _CHANGE
        and e.get("detail", {}).get("name") == name
        and e.get("detail", {}).get("operation") == operation
    )


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a parameter puts a Parameter Store Change event with operation Delete, the
    parameter's name, type, description and ARN on the default bus; the parameter is then gone.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitoring-systems-manager-event-examples.html
    """
    events, ssm, sqs = ctx.client("events"), ctx.client("ssm"), ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-pdel-")
    description = "parameter whose deletion is announced"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-pdelq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-xsvc-pdelr-")
    pattern = {"source": ["aws.ssm"], "detail-type": [_CHANGE], "detail": {"name": [name]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), Tags=tag)["RuleArn"]
    ctx.on_cleanup(_teardown(lambda r=rule: events.delete_rule(Name=r), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda r=rule: events.remove_targets(Rule=r, Ids=["queue"]),
                             "ResourceNotFoundException"))
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"

    ssm.put_parameter(Name=name, Value="first", Type="String", Description=description, Tags=tag)
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    seen: dict = {}
    _warm(ctx, ssm, sqs, url, seen, name, description)

    ssm.delete_parameter(Name=name)
    deleted = _await(ctx, sqs, url, seen, _op(name, "Delete"), "Delete")

    partition = rule_arn.split(":")[1]
    arn = f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter/{name}"
    for event in deleted:
        assert event["source"] == "aws.ssm", f"source was {event['source']!r}"
        assert event["resources"] == [arn], f"resources were {event['resources']!r}"
        assert event["account"] == ctx.account, f"account had {len(event['account'])} characters"
        assert event["region"] == ctx.region, f"region was {event['region']!r}"
        want = {"operation": "Delete", "name": name, "type": "String", "description": description}
        assert event["detail"] == want, f"detail was {event['detail']!r}, expected {want!r}"

    got = _refusal(lambda: ssm.get_parameter(Name=name))
    assert got == ("ParameterNotFound", ""), f"reading the deleted parameter gave {got!r}"
    again = _refusal(lambda: ssm.delete_parameter(Name=name))
    assert again == ("ParameterNotFound", ""), f"deleting it twice gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
