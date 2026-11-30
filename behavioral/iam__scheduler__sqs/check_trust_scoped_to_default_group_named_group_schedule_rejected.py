"""trust-scoped-to-default-group-named-group-schedule-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-scoped-to-default-group-named-group-schedule-rejected"
GROUP = "trust-conditions"
SERVICES = ["iam", "scheduler", "sqs"]

_UNASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
# How far ahead of creation each one-time schedule fires.
_FIRE_AFTER_S = 40
# Upper bounds: IAM making a new or changed trust policy usable, and a schedule's delivery.
_IAM_WAIT_S = 180
_ARRIVAL_WAIT_S = 360


def _refused(fn):
    """``fn``'s error as (code, message); raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 10, 0)))


def _undo(fn, *absent_codes: str):
    """Cleanup wrapper: ``absent_codes`` mean already deleted, any other failure raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _trust_for_groups(account: str, group_arns: list[str]) -> str:
    """Scheduler may assume the role only for schedules in ``group_arns`` of ``account``."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "scheduler.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {
                            "aws:SourceAccount": account,
                            "aws:SourceArn": group_arns,
                        }
                    },
                }
            ],
        }
    )


def _remove_role(iam, role: str) -> None:
    for inline in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=inline)
    iam.delete_role(RoleName=role)


def _fire_soon() -> str:
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_FIRE_AFTER_S)
    return f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_when_trusted(ctx, sch, request: dict) -> None:
    """CreateSchedule, retrying only the refusal a not-yet-propagated trust policy causes."""
    deadline = _deadline(ctx, _IAM_WAIT_S)
    tries = 0
    while True:
        tries += 1
        try:
            sch.create_schedule(ScheduleExpression=_fire_soon(), **request)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            if tries >= 10 or time.monotonic() >= deadline:
                raise
        time.sleep(min(2 ** tries, 20))


def _await_markers(ctx, sqs, url: str, markers: set[str]) -> dict[str, str]:
    """Bodies by marker, once every marker in ``markers`` has been received from ``url``."""
    bodies: dict[str, str] = {}
    deadline = _deadline(ctx, _ARRIVAL_WAIT_S)
    while not markers <= set(bodies):
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"still waiting for {sorted(markers - set(bodies))!r}; got {sorted(bodies)!r}"
            )
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in batch.get("Messages", []):
            bodies[json.loads(msg["Body"])["marker"]] = msg["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


# timing:real-time — schedule: 40 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection",
    "cap:c7",
    "cap:c4",
    "concern:negative-classes",
    "concern:eventing",
    "concern:e2e",
    "dp:api",
    "plane:control",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """aws:SourceArn is the schedule's group: a role trusted only for the default group serves a
    schedule created without GroupName and refuses one in a named group until that group is added.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-group.html
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    label = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-dgrp-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    named = ctx.unique_name("sim2real-xsvc-dgrp-")
    named_arn = sch.create_schedule_group(Name=named, Tags=label)["ScheduleGroupArn"]
    ctx.on_cleanup(_undo(lambda: sch.delete_schedule_group(Name=named), "ResourceNotFoundException"))
    default_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/default"

    role = ctx.unique_name("sim2real-xsvc-dgrp-r-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust_for_groups(ctx.account, [default_arn]),
        Tags=label,
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="send-to-own-queue",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}
                ],
            }
        ),
    )

    def _request(marker: str, group: str | None) -> tuple[str, dict]:
        name = ctx.unique_name("sim2real-xsvc-dgrp-s-")
        if group is None:
            ctx.on_cleanup(_undo(lambda n=name: sch.delete_schedule(Name=n), "ResourceNotFoundException"))
        else:
            ctx.on_cleanup(
                _undo(
                    lambda n=name: sch.delete_schedule(Name=n, GroupName=group),
                    "ResourceNotFoundException",
                )
            )
        body = {
            "Name": name,
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": queue_arn,
                "RoleArn": role_arn,
                "Input": json.dumps({"marker": marker}),
                "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 600},
            },
        }
        if group is not None:
            body["GroupName"] = group
        return name, body

    # Control: no GroupName, so the schedule lands in the default group the trust names.
    home_marker = ctx.unique_name("default-")
    home_name, home_request = _request(home_marker, None)
    _create_when_trusted(ctx, sch, home_request)
    home = sch.get_schedule(Name=home_name)
    assert home["GroupName"] == "default", (
        f"a schedule created without GroupName is in group {home['GroupName']!r}, not 'default'"
    )
    home_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{home_name}"
    assert home["Arn"] == home_arn, f"the default-group schedule's ARN is {home['Arn']!r}"

    # The one broken thing: the same role on a schedule in a group the trust does not name.
    away_marker = ctx.unique_name("named-")
    away_name, away_request = _request(away_marker, named)
    got = _refused(lambda: sch.create_schedule(ScheduleExpression=_fire_soon(), **away_request))
    assert got == ("ValidationException", _UNASSUMABLE), (
        f"a schedule in a group outside the trust's aws:SourceArn gave {got!r}, expected "
        f"ValidationException {_UNASSUMABLE!r}"
    )
    absent = _refused(lambda: sch.get_schedule(Name=away_name, GroupName=named))
    assert absent == ("ResourceNotFoundException", f"Schedule {away_name} does not exist."), (
        f"the refused schedule reads back as {absent!r}, expected it not to exist"
    )

    arrived = _await_markers(ctx, sqs, url, {home_marker})
    assert json.loads(arrived[home_marker]) == {"marker": home_marker}, (
        f"the default-group schedule delivered {arrived[home_marker]!r}, expected its own Input"
    )
    assert away_marker not in arrived, f"the refused schedule delivered: {sorted(arrived)!r}"

    # Restore: the trust now also names the group, and the identical request is accepted.
    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=_trust_for_groups(ctx.account, [default_arn, named_arn])
    )
    _create_when_trusted(ctx, sch, away_request)
    placed = sch.get_schedule(Name=away_name, GroupName=named)
    assert placed["Arn"] == f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/{named}/{away_name}", (
        f"the accepted schedule's ARN {placed['Arn']!r} does not place it in group {named!r}"
    )
    later = _await_markers(ctx, sqs, url, {away_marker})
    assert json.loads(later[away_marker]) == {"marker": away_marker}, (
        f"the named-group schedule delivered {later[away_marker]!r}, expected its own Input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
