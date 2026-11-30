"""schedule-in-agent-space-group-updates-the-agent-space."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-in-agent-space-group-updates-the-agent-space"
GROUP = "universal-target"
SERVICES = ["scheduler", "securityagent"]

_UPDATE_ACTION = "arn:aws:scheduler:::aws-sdk:securityagent:updateAgentSpace"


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


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_group(sch, group: str, budget_s: float) -> None:
    """Delete the schedule group and wait until Scheduler no longer finds it."""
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


def _create_schedule(sch, attempts: int = 10, **kwargs) -> None:
    """CreateSchedule, waiting out IAM propagation of the new role's trust policy."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            sch.create_schedule(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)


def _description(sa, agent_space_id: str):
    spaces = sa.batch_get_agent_spaces(agentSpaceIds=[agent_space_id])["agentSpaces"]
    assert len(spaces) == 1, f"BatchGetAgentSpaces returned {len(spaces)} spaces for one id"
    return spaces[0]


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
    "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A schedule in the group named after an Agent Space ID assumes a role trusted only for that
    group, and its updateAgentSpace universal target renames and re-describes that Agent Space,
    again at the next rate period after the caller undoes those values.

    Reference: https://docs.aws.amazon.com/securityagent/latest/userguide/create-iam-role.html
    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sa = ctx.client("securityagent")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-sasch-")
    policy = "start-agent-space-jobs"
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))

    space_name = ctx.unique_name("sim2real-xsvc-space-")
    space = sa.create_agent_space(
        name=space_name,
        description="initial description",
        tags={"sim2real": CHECK},
    )
    space_id = space["agentSpaceId"]
    ctx.on_cleanup(
        _teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException")
    )
    space_arn = f"arn:aws:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"

    group_arn = sch.create_schedule_group(
        Name=space_id, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ScheduleGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(sch, space_id, 60))

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account, "aws:SourceArn": group_arn}
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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

    marker = ctx.unique_name("set-by-schedule-")
    renamed = ctx.unique_name("sim2real-xsvc-renamed-")
    schedule = ctx.unique_name("sim2real-xsvc-run-")
    _create_schedule(
        sch,
        Name=schedule,
        GroupName=space_id,
        ScheduleExpression="rate(1 minute)",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": _UPDATE_ACTION,
            "RoleArn": role_arn,
            "Input": json.dumps(
                {"AgentSpaceId": space_id, "Name": renamed, "Description": marker}
            ),
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: sch.delete_schedule(Name=schedule, GroupName=space_id), "ResourceNotFoundException"
    ))

    stored = sch.get_schedule(Name=schedule, GroupName=space_id)
    assert stored["GroupName"] == space_id, (
        f"the schedule landed in group {stored['GroupName']!r}, not the Agent Space's group"
    )

    # Invocations start at the next rate boundary; the poll ends well inside the check's budget.
    remaining = ctx.time_left()
    budget_s = 240.0 if remaining is None else max(30.0, min(240.0, remaining - 90))
    deadline = time.monotonic() + budget_s
    current = _description(sa, space_id)
    while current.get("description") != marker and time.monotonic() < deadline:
        time.sleep(2)
        current = _description(sa, space_id)

    assert current.get("description") == marker, (
        f"after {budget_s:.0f}s the Agent Space description is {current.get('description')!r}, "
        f"not the value the scheduled updateAgentSpace call carried"
    )
    assert current.get("name") == renamed, (
        f"the Agent Space name is {current.get('name')!r}, not the name the scheduled call carried"
    )
    assert current.get("agentSpaceId") == space_id, (
        f"BatchGetAgentSpaces answered for a different Agent Space: {current.get('agentSpaceId')!r}"
    )

    # A rate schedule keeps firing: undo the scheduled values, then the next period restores them.
    sa.update_agent_space(agentSpaceId=space_id, name=space_name, description="reset by caller")
    reset = _description(sa, space_id)
    assert (reset.get("name"), reset.get("description")) == (space_name, "reset by caller"), (
        f"the direct UpdateAgentSpace left name {reset.get('name')!r}, "
        f"description {reset.get('description')!r}"
    )
    remaining = ctx.time_left()
    again_s = 150.0 if remaining is None else max(30.0, min(150.0, remaining - 90))
    deadline = time.monotonic() + again_s
    current = reset
    while current.get("description") != marker and time.monotonic() < deadline:
        time.sleep(2)
        current = _description(sa, space_id)
    assert (current.get("name"), current.get("description")) == (renamed, marker), (
        f"{again_s:.0f}s after the reset the Agent Space reads name {current.get('name')!r}, "
        f"description {current.get('description')!r}, not the values of the next scheduled call"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
