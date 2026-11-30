"""create-schedule-sqs-message-group-id-over-maximum-length-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-sqs-message-group-id-over-maximum-length-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]

_UNASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)


def _gone_ok(undo, *codes):
    """A cleanup calling ``undo``; it returns quietly only on one of the not-found ``codes``."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal_of(fn):
    """``(code, message)`` from the ClientError ``fn`` raises; success raises AssertionError."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {reply!r}")


def _send_role(ctx, iam, queue_arn) -> str:
    """A role EventBridge Scheduler can assume that may send only to ``queue_arn``."""
    role = ctx.unique_name("sim2real-mgid-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-to-own-queue"),
        "NoSuchEntity",
    ))
    return arn


def _create_once_role_visible(create):
    """Run ``create``, retrying while a fresh role is not yet assumable by the scheduler."""
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") != _UNASSUMABLE:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off and try again.
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SQS target's MessageGroupId may be 128 characters, which GetSchedule echoes back;
    CreateSchedule refuses one of 129 characters and creates no schedule.
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    loose = ctx.client("scheduler", config=Config(parameter_validation=False))

    queue_name = ctx.unique_name("sim2real-mgid-q-") + ".fifo"
    queue_url = sqs.create_queue(
        QueueName=queue_name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_gone_ok(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    role_arn = _send_role(ctx, iam, queue_arn)

    # Thirty days ahead and disabled: neither schedule can fire while the check runs.
    when = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S")

    def _schedule(name, group_id, client):
        return client.create_schedule(
            Name=name,
            ScheduleExpression=f"at({when})",
            State="DISABLED",
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}",
                    "SqsParameters": {"MessageGroupId": group_id}},
        )

    widest = "g-" * 64
    accepted = ctx.unique_name("sim2real-mgid-ok-")
    ctx.on_cleanup(_gone_ok(lambda: sch.delete_schedule(Name=accepted), "ResourceNotFoundException"))
    _create_once_role_visible(lambda: _schedule(accepted, widest, sch))
    echoed = sch.get_schedule(Name=accepted)["Target"]["SqsParameters"]["MessageGroupId"]
    assert echoed == widest, f"a 128-character MessageGroupId read back as {echoed!r}"

    overlong = widest + "z"
    refused = ctx.unique_name("sim2real-mgid-no-")
    ctx.on_cleanup(_gone_ok(lambda: sch.delete_schedule(Name=refused), "ResourceNotFoundException"))
    got = _refusal_of(lambda: _schedule(refused, overlong, loose))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{overlong}' at 'target.sqsParameters.messageGroupId' "
        "failed to satisfy constraint: Member must have length less than or equal to 128",
    ), f"a 129-character MessageGroupId was answered with {got!r}"

    absent = _refusal_of(lambda: sch.get_schedule(Name=refused))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused} does not exist."), (
        f"the refused schedule reads back as {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
