"""list-wildcard-action-allows-list-operations-not-get."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-wildcard-action-allows-list-operations-not-get"
GROUP = "iam-action-wildcard"
SERVICES = ["iam", "scheduler"]

_TAG_VALUE = "list-wildcard"
_SESSION = "list-wildcard-caller"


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


def _new_role(ctx, iam, partition: str, name: str, trust: dict, policy: dict | None) -> str:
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
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return arn


def _assume(sts, role_arn: str) -> dict:
    """Temporary credentials for a role created moments ago; its trust has no state to poll."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _granted(fn):
    """``fn()`` once the new session and its identity policy are in force; other errors raise."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            err = (code, exc.response["Error"].get("Message", ""))
            if (code != "AccessDeniedException" and err != _TOKEN_NOT_YET) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _listed(fn, present):
    """``fn()`` once ``present`` holds for its answer; a list read after a write may lag it."""
    for attempt in range(10):
        got = _granted(fn)
        if present(got) or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy granting scheduler:List* lets its holder call ListSchedules,
    ListScheduleGroups and ListTagsForResource, while GetSchedule and GetScheduleGroup stay
    refused.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    sqs = ctx.client("sqs")
    sched = ctx.client("scheduler")
    partition = sched.meta.partition
    owned = f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}"

    queue_name = ctx.unique_name("sim2real-xsvc-lw-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    target_role = _new_role(
        ctx, iam, partition, ctx.unique_name("sim2real-xsvc-lw-tgt-"),
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]},
    )
    caller_name = ctx.unique_name("sim2real-xsvc-lw-call-")
    caller_role = _new_role(
        ctx, iam, partition, caller_name,
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]},
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "scheduler:List*", "Resource": "*"}]},
    )

    group = ctx.unique_name("sim2real-xsvc-lw-grp-")
    group_arn = sched.create_schedule_group(
        Name=group, Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])["ScheduleGroupArn"]
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule_group(Name=group),
                             "ResourceNotFoundException"))
    assert group_arn == f"{owned}:schedule-group/{group}", (
        f"CreateScheduleGroup returned an ARN ending {_arn_tail(group_arn)!r}, expected "
        f"schedule-group/{group} in the check's own Region, account and partition"
    )
    schedule = ctx.unique_name("sim2real-xsvc-lw-sch-")
    for attempt in range(10):
        try:
            schedule_arn = sched.create_schedule(
                Name=schedule, GroupName=group, State="DISABLED",
                ScheduleExpression="rate(1 day)", FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": target_role, "Input": "{}"},
            )["ScheduleArn"]
            break
        except ClientError as exc:
            # A just-created target role is refused until IAM can hand it to Scheduler.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: sched.delete_schedule(Name=schedule, GroupName=group),
                             "ResourceNotFoundException"))
    assert schedule_arn == f"{owned}:schedule/{group}/{schedule}", (
        f"CreateSchedule returned an ARN ending {_arn_tail(schedule_arn)!r}, expected "
        f"schedule/{group}/{schedule} in the check's own Region, account and partition"
    )

    assumed = _assume(sts, caller_role)
    principal = assumed["AssumedRoleUser"]["Arn"]
    assert principal == (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"
    ), (
        f"AssumeRole returned a session ARN ending {_arn_tail(principal)!r}, expected "
        f"assumed-role/{caller_name}/{_SESSION} in the check's own account and partition"
    )
    creds = assumed["Credentials"]
    as_caller = ctx.client("scheduler", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    listed = _listed(lambda: as_caller.list_schedules(GroupName=group),
                     lambda r: any(s["Name"] == schedule for s in r["Schedules"]))
    names = [s["Name"] for s in listed["Schedules"]]
    assert names == [schedule], (
        f"ListSchedules in the check's own group under scheduler:List* returned {names!r}, "
        f"expected exactly the one schedule the check created"
    )

    groups = _listed(lambda: as_caller.list_schedule_groups(NamePrefix=group),
                     lambda r: any(g["Name"] == group for g in r["ScheduleGroups"]))
    group_names = [g["Name"] for g in groups["ScheduleGroups"]]
    assert group_names == [group], (
        f"ListScheduleGroups by the group's own name under scheduler:List* returned "
        f"{group_names!r}, expected exactly the check's group"
    )

    group_tags = _listed(lambda: as_caller.list_tags_for_resource(ResourceArn=group_arn),
                         lambda r: bool(r["Tags"]))["Tags"]
    assert group_tags == [{"Key": "sim2real", "Value": _TAG_VALUE}], (
        f"ListTagsForResource, which also begins with List, returned {group_tags!r} for the group"
    )

    got = _refusal(lambda: as_caller.get_schedule(Name=schedule, GroupName=group))
    assert _no_grant(got, "scheduler:GetSchedule", f"schedule/{group}/{schedule}"), (
        f"GetSchedule under a List-only grant answered {_shown(got)!r}"
    )

    got = _refusal(lambda: as_caller.get_schedule_group(Name=group))
    assert _no_grant(got, "scheduler:GetScheduleGroup", f"schedule-group/{group}"), (
        f"GetScheduleGroup under a List-only grant answered {_shown(got)!r}"
    )

    own = sched.get_schedule(Name=schedule, GroupName=group)
    assert (own["Arn"], own["State"]) == (schedule_arn, "DISABLED"), (
        f"the schedule read back as the account's own caller was {own['State']!r}, "
        f"expected the DISABLED schedule the check created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
