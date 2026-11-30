"""create-schedule-state-outside-enum-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-state-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(ctx, sch, name: str, call):
    """``(code, message)`` of a refused create; an accepted one is cleaned up and fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    raise AssertionError(f"CreateSchedule was expected to be refused but returned {result!r}")


def _queue_and_role(ctx, sqs, iam):
    """An SQS queue the schedule names as its target and a role Scheduler may assume to send to it."""
    queue_name = ctx.unique_name("sim2real-sched-state-q-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    role_name = ctx.unique_name("sim2real-sched-state-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="send-to-queue", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send-to-queue"),
            "NoSuchEntity",
        )
    )
    return queue_arn, role_arn


def _create_when_role_visible(call):
    """Run ``call``, retrying while a just-created role is not yet assumable (bounded, backing off)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule accepts State DISABLED but refuses a State outside ENABLED and DISABLED,
    a lowercase spelling included, and stores no schedule under the refused name.
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    queue_arn, role_arn = _queue_and_role(ctx, sqs, iam)

    fire_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
    request = {
        "ScheduleExpression": f"at({fire_at:%Y-%m-%dT%H:%M:%S})",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {"Arn": queue_arn, "RoleArn": role_arn, "Input": "state-probe"},
    }

    control = ctx.unique_name("sim2real-sched-state-ok-")
    _create_when_role_visible(
        lambda: sch.create_schedule(Name=control, State="DISABLED", **request)
    )
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule(Name=control), "ResourceNotFoundException")
    )
    stored = sch.get_schedule(Name=control)
    assert stored["State"] == "DISABLED", f"control schedule State is {stored['State']!r}, not DISABLED"

    for bad_state in ("PAUSED", "disabled"):
        refused = ctx.unique_name("sim2real-sched-state-bad-")
        got = _refusal(
            ctx, sch, refused, lambda: sch.create_schedule(Name=refused, State=bad_state, **request)
        )
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{bad_state}' at 'state' failed to satisfy "
            "constraint: Member must satisfy enum value set: [ENABLED, DISABLED]",
        )
        assert got == expected, f"State {bad_state!r}: expected {expected!r}, got {got!r}"

        try:
            leaked = sch.get_schedule(Name=refused)
        except ClientError as exc:
            absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            raise AssertionError(f"refused schedule exists anyway, State {leaked.get('State')!r}")
        assert absent == ("ResourceNotFoundException", f"Schedule {refused} does not exist."), (
            f"GetSchedule of the refused name answered {absent!r}"
        )

    again = sch.get_schedule(Name=control)
    assert again["State"] == "DISABLED", f"control State changed to {again['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
