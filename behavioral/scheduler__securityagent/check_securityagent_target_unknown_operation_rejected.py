"""securityagent-target-unknown-operation-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securityagent-target-unknown-operation-rejected"
GROUP = "universal-target"
SERVICES = ["scheduler", "securityagent"]

_KNOWN = "arn:aws:scheduler:::aws-sdk:securityagent:updateAgentSpace"
_UNKNOWN_OP = "renameAgentSpace"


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


def _error_of(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _until_assumable(fn, attempts: int = 10):
    """Retry ``fn`` while Scheduler still finds the freshly created role unassumable."""
    pause = 2.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or n == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _remove_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A universal target naming an operation Security Agent does not define is refused at
    CreateSchedule and no schedule exists, while a defined operation with the same role is accepted.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sa = ctx.client("securityagent")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-xsvc-saop-")
    policy = "agent-space-writer"
    ctx.on_cleanup(lambda: _remove_role(iam, role, policy))

    title = ctx.unique_name("sim2real-xsvc-space-")
    sid = sa.create_agent_space(name=title, tags={"sim2real": CHECK})["agentSpaceId"]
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
    body = json.dumps({"AgentSpaceId": sid, "Name": title})

    def create(name: str, target_arn: str):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={"Arn": target_arn, "RoleArn": role_arn, "Input": body},
        )

    control = ctx.unique_name("sim2real-xsvc-known-")
    _until_assumable(lambda: create(control, _KNOWN))
    ctx.on_cleanup(
        _teardown(lambda: sch.delete_schedule(Name=control), "ResourceNotFoundException")
    )
    assert sch.get_schedule(Name=control)["Target"]["Arn"] == _KNOWN, (
        "the control schedule does not target the defined updateAgentSpace operation"
    )

    probe = ctx.unique_name("sim2real-xsvc-unknown-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=probe), "ResourceNotFoundException"))
    refused = _error_of(
        lambda: create(probe, f"arn:aws:scheduler:::aws-sdk:securityagent:{_UNKNOWN_OP}")
    )
    expected = (
        "ValidationException",
        f"Invalid RequestJson provided. Reason The api {_UNKNOWN_OP} is not valid for the service "
        "aws-sdk:securityagent.",
    )
    assert refused == expected, f"an undefined Security Agent operation was answered {refused!r}"
    gone = _error_of(lambda: sch.get_schedule(Name=probe))
    assert gone[0] == "ResourceNotFoundException", (
        f"the refused schedule reads back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
