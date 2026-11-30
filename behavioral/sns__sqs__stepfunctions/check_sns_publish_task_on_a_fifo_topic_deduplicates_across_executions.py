"""sns-publish-task-on-a-fifo-topic-deduplicates-across-executions."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sns-publish-task-on-a-fifo-topic-deduplicates-across-executions"
GROUP = "fifo"
SERVICES = ["sns", "sqs", "stepfunctions"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SEQUENCE = re.compile(r"[0-9]+")

_STATES_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _gone(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _definition(topic_arn: str) -> str:
    """One Task that hands the execution's group and deduplication ids to sns:publish."""
    return json.dumps({
        "StartAt": "Announce",
        "States": {
            "Announce": {
                "Type": "Task",
                "Resource": "arn:aws:states:::sns:publish",
                "Parameters": {
                    "TopicArn": topic_arn,
                    "Message.$": "$.body",
                    "MessageGroupId.$": "$.group",
                    "MessageDeduplicationId.$": "$.dedup",
                },
                "End": True,
            }
        },
    })


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """Poll the execution until it leaves RUNNING, inside the check's remaining time."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 30)
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after its wait: {desc['status']!r}")
        time.sleep(1)


def _execute(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Run one execution to SUCCEEDED, retrying only while the new role's grant propagates."""
    for attempt in range(8):
        arn = sfn.start_execution(stateMachineArn=machine_arn,
                                  input=json.dumps(payload))["executionArn"]
        desc = _finish(ctx, sfn, arn)
        if desc["status"] == "SUCCEEDED":
            return json.loads(desc["output"])
        cause = desc.get("cause") or ""
        # A new role is not usable at once: Step Functions may not assume it yet, or its
        # inline grant may not be effective yet.
        propagating = desc.get("error") == "SNS.AuthorizationErrorException" or (
            desc.get("error") == "States.TaskFailed"
            and cause.startswith("The principal states.amazonaws.com is not authorized")
        )
        if not propagating or attempt == 7:
            raise AssertionError(
                f"execution ended {desc['status']!r} with {desc.get('error')!r}: {cause!r}")
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda: _delete_machine(sfn, arn, 40.0), "StateMachineDoesNotExist"))
    return arn


def _delete_machine(sfn, arn: str, budget_s: float) -> None:
    """Delete the machine and wait until it is gone, so its role outlives the deletion."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still deleting after {budget_s:.0f} s")
        time.sleep(2)


def _drain_until(ctx, sqs, queue_url: str, last_body: str) -> list[dict]:
    """Every message received, deleted as it arrives, until ``last_body`` is among them."""
    seen: list[dict] = []
    deadline = time.monotonic() + _budget_s(ctx, 120.0, 30)
    while True:
        batch = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        for msg in batch:
            seen.append(msg)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        if any(json.loads(m["Body"])["Message"] == last_body for m in seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{last_body!r} never reached the queue; saw {len(seen)} message(s)")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """An sns:publish Task forwards its MessageGroupId and MessageDeduplicationId to a FIFO
    topic: a later execution reusing a deduplication id is accepted but never delivered.
    """
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    sfn = ctx.client("stepfunctions")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-sfnfifo-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"}, Tags=tag,
    )["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-sfnfifo-") + ".fifo",
        Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    role = ctx.unique_name("sim2real-xsvc-sfnfifo-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_STATES_TRUST),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
    }))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish"),
                         "NoSuchEntity"))

    machine = _create_machine(ctx, sfn, ctx.unique_name("sim2real-xsvc-sfnfifo-"),
                              _definition(topic), role_arn)

    group = ctx.unique_name("orders-")
    first_dedup, second_dedup = ctx.unique_name("dedup-a-"), ctx.unique_name("dedup-b-")
    first_body, repeat_body, last_body = (ctx.unique_name(p) for p in ("first-", "repeat-", "last-"))

    first = _execute(ctx, sfn, machine, {"body": first_body, "group": group, "dedup": first_dedup})
    repeat = _execute(ctx, sfn, machine, {"body": repeat_body, "group": group, "dedup": first_dedup})
    last = _execute(ctx, sfn, machine, {"body": last_body, "group": group, "dedup": second_dedup})
    for label, out in (("first", first), ("repeat", repeat), ("last", last)):
        assert _UUID.fullmatch(str(out.get("MessageId"))), (
            f"the {label} execution's Task output should carry a UUID MessageId: {out!r}"
        )
        assert _SEQUENCE.fullmatch(str(out.get("SequenceNumber"))), (
            f"the {label} execution's Task output should carry a numeric SequenceNumber: {out!r}"
        )

    # One message group: had the repeated id been delivered it would arrive before the last one.
    seen = _drain_until(ctx, sqs, queue_url, last_body)
    bodies = [json.loads(m["Body"])["Message"] for m in seen]
    assert bodies == [first_body, last_body], (
        f"the queue should hold the first and last messages in order and never the repeated "
        f"deduplication id's body; got {bodies!r}"
    )
    groups = {m["Attributes"]["MessageGroupId"] for m in seen}
    assert groups == {group}, f"delivered MessageGroupId values were {groups!r}, expected {group!r}"
    envelope_ids = [json.loads(m["Body"])["MessageId"] for m in seen]
    assert envelope_ids == [first["MessageId"], last["MessageId"]], (
        "each delivered envelope's MessageId must be the one its Task output reported; "
        f"got {envelope_ids!r}, expected {[first['MessageId'], last['MessageId']]!r}"
    )

    # The machine's deletion is asynchronous; it ends gone, and only then is its role removed.
    _delete_machine(sfn, machine, _budget_s(ctx, 300.0, 60))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
