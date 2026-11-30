"""trust-deny-on-source-arn-overrides-allow-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-deny-on-source-arn-overrides-allow-rejected"
GROUP = "trust-conditions"
SERVICES = ["iam", "scheduler", "sqs"]

_ROLE_REFUSED = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_OFFSET_S = 40
# Bounds, not expectations: trust-policy propagation in IAM, and a one-time schedule's delivery.
_TRUST_BOUND_S = 180
_RECEIVE_BOUND_S = 360


def _error_of(fn):
    """(code, message) of ``fn``'s refusal; an accepted call is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused, but it returned {out!r}")


def _bound(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 10, 0)))


def _cleanup(fn, *not_found: str):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _trust(account: str, denied_group_arn: str | None) -> str:
    """Allow Scheduler from ``account``; with ``denied_group_arn``, also Deny it for that group."""
    statements = [
        {
            "Sid": "AllowScheduler",
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }
    ]
    if denied_group_arn is not None:
        statements.append(
            {
                "Sid": "DenyOneGroup",
                "Effect": "Deny",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"ArnLike": {"aws:SourceArn": denied_group_arn}},
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _delete_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _one_time() -> str:
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_OFFSET_S)
    return f"at({t.strftime('%Y-%m-%dT%H:%M:%S')})"


def _create_after_propagation(ctx, sch, params: dict) -> None:
    """Create the schedule, retrying a ValidationException only while IAM may still propagate."""
    deadline = _bound(ctx, _TRUST_BOUND_S)
    n = 0
    while True:
        n += 1
        try:
            sch.create_schedule(ScheduleExpression=_one_time(), **params)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            if n >= 10 or time.monotonic() >= deadline:
                raise
        time.sleep(min(2 ** n, 20))


def _drain_until(ctx, sqs, url: str, expected: set[str]) -> dict[str, str]:
    """Receive until each marker in ``expected`` arrived; returns every body seen, by marker."""
    got: dict[str, str] = {}
    deadline = _bound(ctx, _RECEIVE_BOUND_S)
    while not expected <= set(got):
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{sorted(expected - set(got))!r} not delivered; received {sorted(got)!r}"
            )
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for m in resp.get("Messages", []):
            got[json.loads(m["Body"])["marker"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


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
    """An explicit trust-policy Deny on one group's aws:SourceArn beats the account-wide Allow:
    Scheduler cannot use the role there, still uses it for another group, and can once it is gone.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    queue = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-deny-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_cleanup(lambda: sqs.delete_queue(QueueUrl=queue), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    open_group = ctx.unique_name("sim2real-xsvc-deny-open-")
    sch.create_schedule_group(Name=open_group, Tags=tag_list)
    ctx.on_cleanup(_cleanup(lambda: sch.delete_schedule_group(Name=open_group), "ResourceNotFoundException"))
    shut_group = ctx.unique_name("sim2real-xsvc-deny-shut-")
    shut_arn = sch.create_schedule_group(Name=shut_group, Tags=tag_list)["ScheduleGroupArn"]
    ctx.on_cleanup(_cleanup(lambda: sch.delete_schedule_group(Name=shut_group), "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-deny-r-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust(ctx.account, shut_arn), Tags=tag_list
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: _delete_role(iam, role), "NoSuchEntity"))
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

    def _params(group: str, marker: str) -> tuple[str, dict]:
        name = ctx.unique_name("sim2real-xsvc-deny-s-")
        ctx.on_cleanup(
            _cleanup(
                lambda n=name, g=group: sch.delete_schedule(Name=n, GroupName=g),
                "ResourceNotFoundException",
            )
        )
        return name, {
            "Name": name,
            "GroupName": group,
            "ScheduleExpressionTimezone": "UTC",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": queue_arn,
                "RoleArn": role_arn,
                "Input": json.dumps({"marker": marker}),
                "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 600},
            },
        }

    open_marker = ctx.unique_name("open-")
    _, open_params = _params(open_group, open_marker)
    _create_after_propagation(ctx, sch, open_params)

    shut_marker = ctx.unique_name("shut-")
    shut_name, shut_params = _params(shut_group, shut_marker)
    refusal = _error_of(lambda: sch.create_schedule(ScheduleExpression=_one_time(), **shut_params))
    assert refusal == ("ValidationException", _ROLE_REFUSED), (
        f"a schedule in the group the trust denies gave {refusal!r}, expected "
        f"ValidationException {_ROLE_REFUSED!r}"
    )
    listed = {
        s["Name"]
        for page in sch.get_paginator("list_schedules").paginate(GroupName=shut_group)
        for s in page["Schedules"]
    }
    assert shut_name not in listed, f"the refused schedule is listed in its group: {sorted(listed)!r}"

    first = _drain_until(ctx, sqs, queue, {open_marker})
    assert json.loads(first[open_marker]) == {"marker": open_marker}, (
        f"the allowed group's schedule delivered {first[open_marker]!r}, expected its own Input"
    )
    assert shut_marker not in first, f"the denied schedule delivered: {sorted(first)!r}"

    # Restore: drop only the Deny statement; the identical request is now accepted.
    iam.update_assume_role_policy(RoleName=role, PolicyDocument=_trust(ctx.account, None))
    _create_after_propagation(ctx, sch, shut_params)
    stored = sch.get_schedule(Name=shut_name, GroupName=shut_group)
    assert stored["GroupName"] == shut_group, (
        f"the accepted schedule is in group {stored['GroupName']!r}, expected {shut_group!r}"
    )
    second = _drain_until(ctx, sqs, queue, {shut_marker})
    assert json.loads(second[shut_marker]) == {"marker": shut_marker}, (
        f"the formerly denied group's schedule delivered {second[shut_marker]!r}, expected its Input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
