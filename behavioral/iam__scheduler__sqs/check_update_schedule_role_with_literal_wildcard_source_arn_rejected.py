"""update-schedule-role-with-literal-wildcard-source-arn-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-schedule-role-with-literal-wildcard-source-arn-rejected"
GROUP = "trust-conditions"
SERVICES = ["iam", "scheduler", "sqs"]

_CANNOT_ASSUME = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_AHEAD_S = 40
# Ceilings on waiting for IAM to serve a trust policy, and for the schedule's message to land.
_IAM_CEILING_S = 180
_SQS_CEILING_S = 360


def _rejection(fn):
    """The refusal ``fn`` raises, as (code, message); if it succeeds, that is the failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused; it returned {result!r}")


def _cutoff(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else min(cap_s, max(left - 10, 0)))


def _safe(fn, *gone_codes: str):
    def wrapped() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return wrapped


def _scheduler_trust(account: str, operator: str, pattern: str) -> str:
    """Scheduler trust with aws:SourceArn ``pattern`` under ``operator``, for ``account`` only."""
    cond: dict = {"StringEquals": {"aws:SourceAccount": account}}
    cond.setdefault(operator, {})["aws:SourceArn"] = pattern
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": cond,
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _purge_role(iam, name: str) -> None:
    for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=p)
    iam.delete_role(RoleName=name)


def _new_role(ctx, iam, trust: str, queue_arn: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-upd-r-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda n=name: _purge_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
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
    return name, arn


def _at_expression() -> str:
    at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_AHEAD_S)
    return f"at({at.strftime('%Y-%m-%dT%H:%M:%S')})"


def _definition(group: str, name: str, queue_arn: str, role_arn: str, marker: str) -> dict:
    return {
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


def _retry_propagation(ctx, call, definition: dict) -> None:
    """``call`` the definition with a fresh at(), retrying ValidationException while IAM settles."""
    deadline = _cutoff(ctx, _IAM_CEILING_S)
    k = 0
    while True:
        k += 1
        try:
            call(ScheduleExpression=_at_expression(), **definition)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            if k >= 10 or time.monotonic() >= deadline:
                raise
        time.sleep(min(2 ** k, 20))


def _wait_for(ctx, sqs, url: str, marker: str) -> dict[str, str]:
    """Every body received from ``url`` by marker, once ``marker`` is among them."""
    bodies: dict[str, str] = {}
    deadline = _cutoff(ctx, _SQS_CEILING_S)
    while marker not in bodies:
        if time.monotonic() >= deadline:
            raise AssertionError(f"{marker!r} never arrived; received {sorted(bodies)!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", []):
            bodies[json.loads(m["Body"])["marker"]] = m["Body"]
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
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
    """UpdateSchedule to a role trusting a wildcard aws:SourceArn under StringEquals is refused and
    the schedule keeps its role and delivers with it; under ArnLike the same update is accepted.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-upd-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_safe(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    prefix = ctx.unique_name("sim2real-xsvc-upd-g-")
    group = f"{prefix}-1"
    sch.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_safe(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException"))
    wildcard = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule-group/{prefix}-*"

    literal_name, literal_role = _new_role(
        ctx, iam, _scheduler_trust(ctx.account, "StringEquals", wildcard), queue_arn
    )
    _, working_role = _new_role(
        ctx, iam, _scheduler_trust(ctx.account, "ArnLike", wildcard), queue_arn
    )

    name = ctx.unique_name("sim2real-xsvc-upd-s-")
    ctx.on_cleanup(
        _safe(lambda: sch.delete_schedule(Name=name, GroupName=group), "ResourceNotFoundException")
    )
    first_marker = ctx.unique_name("kept-")
    _retry_propagation(
        ctx, sch.create_schedule, _definition(group, name, queue_arn, working_role, first_marker)
    )
    before = sch.get_schedule(Name=name, GroupName=group)

    # The working role is usable, so the older literal-wildcard role has propagated as well.
    swap_marker = ctx.unique_name("swapped-")
    swap = _definition(group, name, queue_arn, literal_role, swap_marker)
    got = _rejection(lambda: sch.update_schedule(ScheduleExpression=_at_expression(), **swap))
    assert got == ("ValidationException", _CANNOT_ASSUME), (
        f"updating to a role with a StringEquals wildcard aws:SourceArn gave {got!r}, expected "
        f"ValidationException {_CANNOT_ASSUME!r}"
    )
    after = sch.get_schedule(Name=name, GroupName=group)
    assert after["Target"]["RoleArn"] == working_role, (
        f"the refused update changed the stored role to {after['Target']['RoleArn']!r}"
    )
    assert (after["ScheduleExpression"], after["Target"]["Input"]) == (
        before["ScheduleExpression"],
        before["Target"]["Input"],
    ), (
        f"the refused update changed the schedule: {after['ScheduleExpression']!r} "
        f"{after['Target']['Input']!r}, was {before['ScheduleExpression']!r} "
        f"{before['Target']['Input']!r}"
    )
    assert after["LastModificationDate"] == before["LastModificationDate"], (
        f"the refused update moved LastModificationDate to {after['LastModificationDate']!r}"
    )

    seen = _wait_for(ctx, sqs, url, first_marker)
    assert swap_marker not in seen, f"the refused definition delivered: {sorted(seen)!r}"

    # Restore: the same pattern under ArnLike; the identical update is now accepted.
    iam.update_assume_role_policy(
        RoleName=literal_name, PolicyDocument=_scheduler_trust(ctx.account, "ArnLike", wildcard)
    )
    _retry_propagation(ctx, sch.update_schedule, swap)
    updated = sch.get_schedule(Name=name, GroupName=group)
    assert updated["Target"]["RoleArn"] == literal_role, (
        f"the accepted update stores role {updated['Target']['RoleArn']!r}, expected {literal_role!r}"
    )
    later = _wait_for(ctx, sqs, url, swap_marker)
    assert json.loads(later[swap_marker]) == {"marker": swap_marker}, (
        f"the updated schedule delivered {later[swap_marker]!r}, expected its new Input"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
