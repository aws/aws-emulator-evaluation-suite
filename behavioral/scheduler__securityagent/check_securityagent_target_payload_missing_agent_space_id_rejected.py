"""securityagent-target-payload-missing-agent-space-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securityagent-target-payload-missing-agent-space-id-rejected"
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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _accepted(fn, attempts: int = 10):
    """Call ``fn`` until the new role is assumable by Scheduler."""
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


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSchedule checks a Security Agent universal target's Input against the operation's
    request shape: a payload lacking the AgentSpaceId member is refused, its legal twin is not.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-universal.html
    """
    sa = ctx.client("securityagent")
    sch = ctx.client("scheduler")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-xsvc-sapay-")
    policy = "update-own-agent-space"
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))

    space_name = ctx.unique_name("sim2real-xsvc-space-")
    space_id = sa.create_agent_space(name=space_name, tags={"sim2real": CHECK})["agentSpaceId"]
    ctx.on_cleanup(
        _teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException")
    )
    space_arn = f"arn:aws:securityagent:{ctx.region}:{ctx.account}:agent-space/{space_id}"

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
        Tags=tag,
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

    def schedule(name: str, payload: dict):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(1 day)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={"Arn": _UPDATE_ACTION, "RoleArn": role_arn, "Input": json.dumps(payload)},
        )

    good = ctx.unique_name("sim2real-xsvc-good-")
    _accepted(lambda: schedule(good, {"AgentSpaceId": space_id, "Name": space_name}))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=good), "ResourceNotFoundException"))
    stored = json.loads(sch.get_schedule(Name=good)["Target"]["Input"])
    assert stored == {"AgentSpaceId": space_id, "Name": space_name}, (
        f"the accepted schedule stored Input {stored!r}"
    )

    # The same values under the lower-camel keys the REST wire uses, which the shape does not name.
    bad = ctx.unique_name("sim2real-xsvc-bad-")
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad), "ResourceNotFoundException"))
    got = _refusal(lambda: schedule(bad, {"agentSpaceId": space_id, "name": space_name}))
    assert got == (
        "ValidationException",
        "Invalid RequestJson provided. Reason Request payload is missing the following "
        "field(s): AgentSpaceId.",
    ), f"CreateSchedule with an Input lacking AgentSpaceId answered {got!r}"
    absent = _refusal(lambda: sch.get_schedule(Name=bad))
    assert absent[0] == "ResourceNotFoundException", (
        f"the refused schedule reads back as {absent!r}, expected it not to exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
