"""agent-space-group-role-rejected-from-another-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-space-group-role-rejected-from-another-group"
GROUP = "execution-role"
SERVICES = ["scheduler", "securityagent"]

_UPDATE_ACTION = "arn:aws:scheduler:::aws-sdk:securityagent:updateAgentSpace"
_UNASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _accepted(fn, attempts: int = 10):
    """Call ``fn`` until a new trust policy has propagated far enough for Scheduler to accept it."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _drop_group(sch, group: str, budget_s: float) -> None:
    """Delete a schedule group and wait until Scheduler no longer finds it."""
    _teardown(lambda: sch.delete_schedule_group(Name=group), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sch.get_schedule_group(Name=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"schedule group {group!r} still present after {budget_s}s")
        time.sleep(2)


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _trust(account: str, group_arns: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": account},
                "ArnEquals": {"aws:SourceArn": group_arns},
            },
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role trusted only for the Agent Space's schedule group is refused as unassumable for a
    schedule in another group, and accepted there once the trust also names that group.

    Reference: https://docs.aws.amazon.com/securityagent/latest/userguide/create-iam-role.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/cross-service-confused-deputy-prevention.html
    """
    sa = ctx.client("securityagent")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-sagrp-")
    policy = "update-own-agent-space"
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))

    space = sa.create_agent_space(
        name=ctx.unique_name("sim2real-xsvc-space-"), tags={"sim2real": CHECK}
    )
    space_id = space["agentSpaceId"]
    ctx.on_cleanup(
        _teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException")
    )
    space_arn = f"arn:aws:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"

    tag = [{"Key": "sim2real", "Value": CHECK}]
    own_arn = sch.create_schedule_group(Name=space_id, Tags=tag)["ScheduleGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(sch, space_id, 60))
    other = ctx.unique_name("sim2real-xsvc-other-")
    other_arn = sch.create_schedule_group(Name=other, Tags=tag)["ScheduleGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(sch, other, 60))

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust(ctx.account, [own_arn]), Tags=tag
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "securityagent:UpdateAgentSpace",
                "Resource": space_arn,
            }],
        }),
    )

    name = ctx.unique_name("sim2real-xsvc-job-")
    request = {
        "Name": name,
        "ScheduleExpression": "rate(1 day)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "State": "DISABLED",
        "Target": {
            "Arn": _UPDATE_ACTION,
            "RoleArn": role_arn,
            "Input": json.dumps({"AgentSpaceId": space_id, "Name": name, "Description": "x"}),
        },
    }

    # Positive control: the group the trust names accepts the role.
    _accepted(lambda: sch.create_schedule(GroupName=space_id, **request))
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=name, GroupName=space_id), "ResourceNotFoundException"
    ))
    assert sch.get_schedule(Name=name, GroupName=space_id)["Target"]["RoleArn"] == role_arn, (
        "the accepted schedule does not carry the group-scoped role"
    )

    # The same request in a group the trust does not name.
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=name, GroupName=other), "ResourceNotFoundException"
    ))
    got = _refusal(lambda: sch.create_schedule(GroupName=other, **request))
    assert got == ("ValidationException", _UNASSUMABLE), (
        f"CreateSchedule in a group the role's trust does not name answered {got!r}"
    )
    absent = _refusal(lambda: sch.get_schedule(Name=name, GroupName=other))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused schedule reads back as {absent!r}, expected it not to exist"
    )

    # Restore: once the trust also names the other group, the identical request is accepted.
    iam.update_assume_role_policy(
        RoleName=role, PolicyDocument=_trust(ctx.account, [own_arn, other_arn])
    )
    _accepted(lambda: sch.create_schedule(GroupName=other, **request))
    restored = sch.get_schedule(Name=name, GroupName=other)
    assert restored["GroupName"] == other and restored["Target"]["RoleArn"] == role_arn, (
        f"after widening the trust the schedule reads back as group {restored['GroupName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
