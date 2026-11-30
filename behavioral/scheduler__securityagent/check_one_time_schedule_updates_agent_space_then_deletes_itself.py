"""one-time-schedule-updates-agent-space-then-deletes-itself."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-time-schedule-updates-agent-space-then-deletes-itself"
GROUP = "one-time"
SERVICES = ["scheduler", "securityagent"]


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


def _clear_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _schedule_state(sch, name: str):
    """The schedule's stored record, or None once Scheduler no longer has it."""
    try:
        return sch.get_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _space(sa, sid: str) -> dict:
    found = sa.batch_get_agent_spaces(agentSpaceIds=[sid])["agentSpaces"]
    assert len(found) == 1, f"BatchGetAgentSpaces returned {len(found)} records for one id"
    return found[0]


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
    "plane:data", "timing:real-time",
)
def run(ctx) -> None:
    """A one-time at() schedule with ActionAfterCompletion DELETE calls Security Agent,
    the Agent Space carries the values it sent, and the schedule then no longer exists.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-schedule-delete.html
    """
    sa = ctx.client("securityagent")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-saonce-")
    policy = "agent-space-update"
    ctx.on_cleanup(lambda: _clear_role(iam, role, policy))

    sid = sa.create_agent_space(
        name=ctx.unique_name("sim2real-xsvc-space-"), description="before", tags={"sim2real": CHECK}
    )["agentSpaceId"]
    ctx.on_cleanup(
        _teardown(lambda: sa.delete_agent_space(agentSpaceId=sid), "ResourceNotFoundException")
    )

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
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
                "Resource": f"arn:aws:securityagent:{ctx.region}:{ctx.account}:agent-space/{sid}",
            }],
        }),
    )

    new_name = ctx.unique_name("sim2real-xsvc-once-")
    note = ctx.unique_name("written-once-")
    # The lead outlasts the role-propagation retries below (up to 110 s of sleeps).
    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=150)
    name = ctx.unique_name("sim2real-xsvc-at-")
    attempts, pause = 10, 2.0
    for n in range(attempts):  # a new role is briefly unassumable to Scheduler
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"},
                ActionAfterCompletion="DELETE",
                Target={
                    "Arn": "arn:aws:scheduler:::aws-sdk:securityagent:updateAgentSpace",
                    "RoleArn": role_arn,
                    "Input": json.dumps(
                        {"AgentSpaceId": sid, "Name": new_name, "Description": note}
                    ),
                },
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or n == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    assert _schedule_state(sch, name)["ActionAfterCompletion"] == "DELETE", (
        "the stored schedule does not carry ActionAfterCompletion DELETE"
    )

    remaining = ctx.time_left()
    budget_s = 300.0 if remaining is None else max(30.0, min(300.0, remaining - 60))
    deadline = time.monotonic() + budget_s
    seen = _space(sa, sid)
    while seen.get("description") != note and time.monotonic() < deadline:
        time.sleep(2)
        seen = _space(sa, sid)
    assert (seen.get("name"), seen.get("description")) == (new_name, note), (
        f"after {budget_s:.0f}s the Agent Space reads name={seen.get('name')!r} "
        f"description={seen.get('description')!r}, not the values the one-time schedule sent"
    )

    remaining = ctx.time_left()
    gone_budget_s = 180.0 if remaining is None else max(30.0, min(180.0, remaining - 30))
    gone_by = time.monotonic() + gone_budget_s
    left = _schedule_state(sch, name)
    while left is not None and time.monotonic() < gone_by:
        time.sleep(2)
        left = _schedule_state(sch, name)
    assert left is None, (
        f"after {gone_budget_s:.0f}s the completed one-time schedule still exists "
        f"in state {left.get('State')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
