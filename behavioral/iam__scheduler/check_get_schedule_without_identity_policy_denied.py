"""get-schedule-without-identity-policy-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-schedule-without-identity-policy-denied"
GROUP = "iam-identity-only"
SERVICES = ["iam", "scheduler"]

_TAG_VALUE = "identity-only"
_SESSION = "identity-only-reader"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_TOKEN_NOT_YET = ("UnrecognizedClientException",
                  "The security token included in the request is invalid.")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead.

    A session minted moments ago may not be recognized yet; only that exact answer is retried.
    """
    for attempt in range(10):
        try:
            got = fn()
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if err != _TOKEN_NOT_YET or attempt == 9:
                return err
            time.sleep(min(2 ** attempt, 8))
            continue
        raise AssertionError(f"the call was expected to be refused but returned {got!r}")
    raise AssertionError("unreachable")


def _no_grant(err: tuple[str, str], action: str, resource_tail: str) -> bool:
    """Whether ``err`` is the refusal of ``action`` for want of an identity grant; the principal
    and resource ARNs are matched by shape only, the resource by its own path."""
    shape = (
        rf"User: arn:[^:\s]+:sts::\d{{12}}:assumed-role/\S+ is not authorized to perform: "
        rf"{re.escape(action)} on resource: arn:[^:\s]+:scheduler:[^:\s]+:\d{{12}}:"
        rf"{re.escape(resource_tail)} because no identity-based policy allows the "
        rf"{re.escape(action)} action"
    )
    return err[0] == "AccessDeniedException" and re.fullmatch(shape, err[1]) is not None


def _shown(err: tuple[str, str]) -> tuple[str, str]:
    """``err`` with every ARN elided, for a failure message that never prints the account."""
    return err[0], re.sub(r"arn:\S+", "<arn>", err[1])


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _arn_tail(arn: str) -> str:
    """The resource part of an ARN, for a failure message that never prints the account."""
    return arn.split(":", 5)[-1]


def _make_role(ctx, iam, partition: str, name: str, trust: dict) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{name}", (
        f"CreateRole returned an ARN ending {_arn_tail(arn)!r}, expected role/{name} "
        f"in the check's own account and partition"
    )
    return arn


def _schedule(sched, name: str, group: str, queue_arn: str, role_arn: str) -> str:
    """A disabled daily schedule; a fresh target role is retried until Scheduler accepts it."""
    for attempt in range(10):
        try:
            return sched.create_schedule(
                Name=name, GroupName=group, State="DISABLED",
                ScheduleExpression="rate(7 days)", FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": role_arn, "Input": "{}"},
            )["ScheduleArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A same-account role with no identity policy is refused GetSchedule, and an identity grant
    on one schedule ARN opens that schedule only.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")
    partition = sched.meta.partition

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-io-q-"), tags={"sim2real": _TAG_VALUE}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    target_name = ctx.unique_name("sim2real-xsvc-io-tgt-")
    target_role = _make_role(ctx, iam, partition, target_name, {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]})
    iam.put_role_policy(RoleName=target_name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))

    reader_name = ctx.unique_name("sim2real-xsvc-io-rd-")
    reader_role = _make_role(ctx, iam, partition, reader_name, {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})

    group = ctx.unique_name("sim2real-xsvc-io-grp-")
    sched.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))
    opened = ctx.unique_name("sim2real-xsvc-io-open-")
    opened_arn = _schedule(sched, opened, group, queue_arn, target_role)
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=opened, GroupName=group),
                             "ResourceNotFoundException"))
    closed = ctx.unique_name("sim2real-xsvc-io-shut-")
    closed_arn = _schedule(sched, closed, group, queue_arn, target_role)
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=closed, GroupName=group),
                             "ResourceNotFoundException"))
    for name, arn in ((opened, opened_arn), (closed, closed_arn)):
        want = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/{group}/{name}"
        assert arn == want, (
            f"CreateSchedule returned an ARN ending {_arn_tail(arn)!r}, expected "
            f"schedule/{group}/{name} in the check's own Region, account and partition"
        )

    control = sched.get_schedule(Name=opened, GroupName=group)
    assert control["Arn"] == opened_arn, (
        f"the account's own caller read back a schedule shaped {control['Arn'].split(':')[-1]!r}"
    )

    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=reader_role, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            # A role created moments ago exposes no state to poll before its trust is usable.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    principal = assumed["AssumedRoleUser"]["Arn"]
    assert principal == (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{reader_name}/{_SESSION}"
    ), (
        f"AssumeRole returned a session ARN ending {_arn_tail(principal)!r}, expected "
        f"assumed-role/{reader_name}/{_SESSION} in the check's own account and partition"
    )
    creds = assumed["Credentials"]
    reader = ctx.client("scheduler", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    got = _refusal(lambda: reader.get_schedule(Name=opened, GroupName=group))
    assert _no_grant(got, "scheduler:GetSchedule", f"schedule/{group}/{opened}"), (
        f"GetSchedule by a role with no policy answered {_shown(got)!r}"
    )

    iam.put_role_policy(RoleName=reader_name, PolicyName="read-one", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "scheduler:GetSchedule",
                       "Resource": opened_arn}]}))
    for attempt in range(10):
        try:
            read = reader.get_schedule(Name=opened, GroupName=group)
            break
        except ClientError as exc:
            # The new inline policy takes effect after IAM propagation; only the denial is retried.
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not _no_grant(err, "scheduler:GetSchedule", f"schedule/{group}/{opened}") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert (read["Arn"], read["State"]) == (opened_arn, "DISABLED"), (
        f"GetSchedule after the identity grant returned state {read.get('State')!r}"
    )

    got = _refusal(lambda: reader.get_schedule(Name=closed, GroupName=group))
    assert _no_grant(got, "scheduler:GetSchedule", f"schedule/{group}/{closed}"), (
        f"GetSchedule on a schedule the grant does not name answered {_shown(got)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
