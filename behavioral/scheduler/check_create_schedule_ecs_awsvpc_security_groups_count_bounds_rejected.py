"""create-schedule-ecs-awsvpc-security-groups-count-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-awsvpc-security-groups-count-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_ROLE_PENDING = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role_for_scheduler(ctx, iam):
    """A role of the check's own trusting scheduler.amazonaws.com; returns its ARN."""
    name = ctx.unique_name("sim2real-sg-role-")
    doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=doc, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _attempt(call):
    """('ok', response) or (code, message), waiting out the new role's trust propagation."""
    for attempt in range(8):
        try:
            return "ok", call()
        except ClientError as err:
            got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
            if got != _ROLE_PENDING:
                return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"role trust did not propagate: still {_ROLE_PENDING!r}")


def _missing(sch, name):
    """(code, message) GetSchedule answers for ``name``; a found schedule fails the check."""
    try:
        found = sch.get_schedule(Name=name)
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"schedule {name} exists after its create was refused: {found['Arn']!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSchedule accepts an ECS awsvpc network configuration with 5 security groups and
    stores them in order, and refuses 6 or none with a length error, storing nothing.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    raw = ctx.client("scheduler", config=Config(parameter_validation=False))
    role_arn = _role_for_scheduler(ctx, iam)
    base = f"arn:aws:ecs:{ctx.region}:{ctx.account}"
    groups = [f"sg-0{i}{'a' * 15}" for i in range(6)]

    def _create(client, name, security_groups):
        return client.create_schedule(
            Name=name,
            ScheduleExpression="rate(30 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": f"{base}:cluster/{name}",
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": f"{base}:task-definition/{name}:3",
                    "LaunchType": "FARGATE",
                    "NetworkConfiguration": {"awsvpcConfiguration": {
                        "Subnets": ["subnet-0bbbbbbbbbbbbbbbb"],
                        "SecurityGroups": security_groups,
                    }},
                },
            },
        )

    for count, shown in ((6, "[" + ", ".join(groups) + "]"), (0, "[]")):
        name = ctx.unique_name("sim2real-sg-over-")
        got = _attempt(lambda n=name, c=count: _create(raw, n, groups[:c]))
        if got[0] == "ok":
            ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n),
                                     "ResourceNotFoundException"))
        bound = "less than or equal to 5" if count else "greater than or equal to 1"
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{shown}' at "
            "'target.ecsParameters.networkConfiguration.awsvpcConfiguration.securityGroups' "
            f"failed to satisfy constraint: Member must have length {bound}",
        )
        assert got == want, f"{count} security groups gave {got!r}, expected {want!r}"
        gone = _missing(sch, name)
        assert gone == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
            f"GetSchedule after refusing {count} security groups gave {gone!r}"
        )

    kept = ctx.unique_name("sim2real-sg-five-")
    ok = _attempt(lambda: _create(sch, kept, groups[:5]))
    assert ok[0] == "ok", f"5 security groups were refused: {ok!r}"
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=kept), "ResourceNotFoundException"))
    vpc = sch.get_schedule(Name=kept)["Target"]["EcsParameters"]["NetworkConfiguration"]
    stored = vpc["awsvpcConfiguration"]["SecurityGroups"]
    assert stored == groups[:5], f"GetSchedule returned security groups {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
