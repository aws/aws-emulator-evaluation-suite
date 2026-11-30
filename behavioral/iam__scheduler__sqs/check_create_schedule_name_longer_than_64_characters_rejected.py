"""create-schedule-name-longer-than-64-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-name-longer-than-64-characters-rejected"
GROUP = "name-limits"
SERVICES = ["iam", "scheduler", "sqs"]

_ASSUME_NOT_YET_VISIBLE = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error except ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _sender_role(ctx, iam, queue_arn: str) -> str:
    """A role EventBridge Scheduler may assume that can send only to ``queue_arn``."""
    name = ctx.unique_name("sim2real-nm64-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="send-to-own-queue"),
        "NoSuchEntity",
    ))
    return arn


def _create_once_role_visible(scheduler, **kwargs) -> None:
    """CreateSchedule, waiting out a freshly created role's trust becoming visible."""
    for attempt in range(10):
        try:
            scheduler.create_schedule(**kwargs)
            return
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != _ASSUME_NOT_YET_VISIBLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _names_with_prefix(scheduler, prefix: str) -> set[str]:
    pages = scheduler.get_paginator("list_schedules").paginate(NamePrefix=prefix)
    return {s["Name"] for page in pages for s in page["Schedules"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schedule name of exactly 64 characters is stored, and the same name with one more
    character is refused with the name length constraint, leaving no second schedule behind."""
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-nm64-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
    ))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    role_arn = _sender_role(ctx, iam, queue_arn)

    stem = ctx.unique_name("sim2real-nm64-")
    assert len(stem) < 64, f"generated stem is {len(stem)} characters, leaving no room to pad"
    at_limit = (stem + "-" + "k" * 64)[:64]
    past_limit = at_limit + "k"
    common = {
        "State": "DISABLED",
        "ScheduleExpression": "rate(7 days)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "never-sent"},
    }

    _create_once_role_visible(scheduler, Name=at_limit, **common)
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=at_limit), "ResourceNotFoundException"
    ))
    stored = scheduler.get_schedule(Name=at_limit)
    assert stored["Name"] == at_limit, (
        f"GetSchedule returned a name of {len(stored['Name'])} characters, expected the 64 sent"
    )

    code, message = _refusal(lambda: scheduler.create_schedule(Name=past_limit, **common))
    assert code == "ValidationException", f"a 65-character name was refused with {code!r}"
    assert message == (
        f"1 validation error detected: Value '{past_limit}' at 'name' failed to satisfy "
        f"constraint: Member must have length less than or equal to 64"
    ), f"unexpected message for a 65-character name: {message!r}"

    # The listing may trail the create; poll until the stored schedule appears.
    for _ in range(10):
        names = _names_with_prefix(scheduler, at_limit)
        if at_limit in names:
            break
        time.sleep(2)
    assert names == {at_limit}, (
        f"schedules sharing the 64-character prefix are {sorted(names)!r}; "
        "expected only the one created at the limit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
