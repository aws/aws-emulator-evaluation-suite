"""policy-action-without-scheduler-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-action-without-scheduler-prefix-rejected"
GROUP = "iam-action-prefix"
SERVICES = ["iam", "scheduler"]

_TAG_VALUE = "action-prefix"
_SESSION = "action-prefix-caller"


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


def _list_policy(action: str) -> str:
    return json.dumps({"Version": "2012-10-17",
                       "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Scheduler authorizes only actions named with the scheduler prefix: IAM refuses an
    unprefixed action, an events: action grants nothing, and scheduler:ListSchedules does.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")
    partition = sched.meta.partition

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-ap-q-"), tags={"sim2real": _TAG_VALUE}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    target_name = ctx.unique_name("sim2real-xsvc-ap-tgt-")
    target_arn = iam.create_role(
        RoleName=target_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, target_name), "NoSuchEntity"))
    assert target_arn == f"arn:{partition}:iam::{ctx.account}:role/{target_name}", (
        f"CreateRole returned an ARN ending {_arn_tail(target_arn)!r}, expected "
        f"role/{target_name} in the check's own account and partition"
    )
    iam.put_role_policy(RoleName=target_name, PolicyName="send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))

    caller_name = ctx.unique_name("sim2real-xsvc-ap-call-")
    caller_arn = iam.create_role(
        RoleName=caller_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, caller_name), "NoSuchEntity"))
    assert caller_arn == f"arn:{partition}:iam::{ctx.account}:role/{caller_name}", (
        f"CreateRole returned an ARN ending {_arn_tail(caller_arn)!r}, expected "
        f"role/{caller_name} in the check's own account and partition"
    )

    group = ctx.unique_name("sim2real-xsvc-ap-grp-")
    sched.create_schedule_group(Name=group, Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))
    schedule = ctx.unique_name("sim2real-xsvc-ap-sch-")
    for attempt in range(10):
        try:
            sched.create_schedule(
                Name=schedule, GroupName=group, State="DISABLED",
                ScheduleExpression="rate(3 days)", FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": target_arn, "Input": "{}"},
            )
            break
        except ClientError as exc:
            # A just-created target role is refused until IAM can hand it to Scheduler.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=schedule, GroupName=group),
                             "ResourceNotFoundException"))

    got = _refusal(lambda: iam.put_role_policy(
        RoleName=caller_name, PolicyName="bare", PolicyDocument=_list_policy("ListSchedules")))
    assert got == (
        "MalformedPolicyDocument",
        "Actions/Conditions must be prefaced by a vendor, e.g., iam, sdb, ec2, etc.",
    ), f"an action with no service prefix was answered {got!r}"
    held = iam.list_role_policies(RoleName=caller_name)["PolicyNames"]
    assert held == [], f"the refused policy left the caller role holding {held!r}"

    iam.put_role_policy(RoleName=caller_name, PolicyName="list-grant",
                        PolicyDocument=_list_policy("events:ListSchedules"))

    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=caller_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            # A role created moments ago exposes no state to poll before its trust is usable.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    principal = assumed["AssumedRoleUser"]["Arn"]
    assert principal == (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"
    ), (
        f"AssumeRole returned a session ARN ending {_arn_tail(principal)!r}, expected "
        f"assumed-role/{caller_name}/{_SESSION} in the check's own account and partition"
    )
    creds = assumed["Credentials"]
    caller = ctx.client("scheduler", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    got = _refusal(lambda: caller.list_schedules(GroupName=group))
    assert _no_grant(got, "scheduler:ListSchedules", "schedule/*/*"), (
        f"ListSchedules under an events:ListSchedules grant answered {_shown(got)!r}"
    )

    iam.put_role_policy(RoleName=caller_name, PolicyName="list-grant",
                        PolicyDocument=_list_policy("scheduler:ListSchedules"))
    for attempt in range(10):
        try:
            names = [s["Name"] for s in caller.list_schedules(GroupName=group)["Schedules"]]
        except ClientError as exc:
            # The replaced policy takes effect after IAM propagation; only the denial is retried.
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not _no_grant(err, "scheduler:ListSchedules", "schedule/*/*") or attempt == 9:
                raise
        else:
            # A list read after the create may lag it; poll until the schedule appears.
            if schedule in names or attempt == 9:
                break
        time.sleep(min(2 ** attempt, 8))
    assert names == [schedule], (
        f"ListSchedules under scheduler:ListSchedules returned {names!r}, expected the one "
        f"schedule in the check's own group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
