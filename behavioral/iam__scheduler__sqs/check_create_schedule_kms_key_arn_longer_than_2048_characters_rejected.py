"""create-schedule-kms-key-arn-longer-than-2048-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-kms-key-arn-longer-than-2048-characters-rejected"
GROUP = "encryption"
SERVICES = ["iam", "scheduler", "sqs"]

_TRUST_LAG = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found: str):
    """Cleanup that re-raises every delete error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn) -> tuple[str, str]:
    """``fn``'s ClientError as (code, message); returning normally raises AssertionError."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected an error, the call returned {value!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule stores a well-formed KmsKeyArn of exactly 2048 characters and refuses one
    of 2049 characters with the member's length constraint, creating no schedule for it."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-kmslen-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-kmslen-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-only",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-only"), "NoSuchEntity"
    ))

    def request(name: str, kms_key_arn: str) -> dict:
        return {
            "Name": name,
            "State": "DISABLED",
            "ScheduleExpression": "rate(5 days)",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "KmsKeyArn": kms_key_arn,
            "Target": {"Arn": queue_arn, "RoleArn": role_arn},
        }

    arn_head = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"
    at_limit = arn_head + "a" * (2048 - len(arn_head))
    past_limit = at_limit + "a"

    stem = ctx.unique_name("sim2real-kmslen-")
    stored_name = f"{stem}-2048"
    # The role's trust is honoured by the service shortly after CreateRole returns.
    for attempt in range(10):
        try:
            scheduler.create_schedule(**request(stored_name, at_limit))
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _TRUST_LAG or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=stored_name), "ResourceNotFoundException"
    ))
    stored = scheduler.get_schedule(Name=stored_name)["KmsKeyArn"]
    assert stored == at_limit, (
        f"GetSchedule returned a KmsKeyArn of {len(stored)} characters, expected the 2048 sent"
    )

    refused_name = f"{stem}-2049"
    got = _error_of(lambda: scheduler.create_schedule(**request(refused_name, past_limit)))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at 'kmsKeyArn' failed to satisfy "
        f"constraint: Member must have length less than or equal to 2048",
    ), f"a 2049-character key ARN was answered with {got[0]!r}: {got[1][:200]!r}"

    absent = _error_of(lambda: scheduler.get_schedule(Name=refused_name))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused_name} does not exist."), (
        f"the refused schedule reads back as {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
