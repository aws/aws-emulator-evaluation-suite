"""create-schedule-ecs-launch-type-outside-enum-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-launch-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["scheduler"]


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so a delete failing for any reason but not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ecs_role(ctx, iam, taskdef_arn: str) -> str:
    """A role Scheduler can assume that may run only the named task definition."""
    name = ctx.unique_name("sim2real-sched-ecslt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    run_task = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask", "Resource": taskdef_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-task", PolicyDocument=json.dumps(run_task))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-task"), "NoSuchEntity")
    )
    return arn


def _role_settled(call):
    """``call()``, retried with backoff (8 tries at most) while the new role is not yet accepted."""
    wait = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "ValidationException" and "role" in err["Message"].lower()
            if not retryable or attempt == 7:
                raise
            time.sleep(wait)
            wait = min(2 * wait, 20.0)
    raise AssertionError("role never became usable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS target's LaunchType must be EC2, FARGATE or EXTERNAL: EXTERNAL is stored and read back,
    while FARGATE_SPOT, a capacity provider name rather than a launch type, is refused and not stored.
    """
    sch = ctx.client("scheduler")
    family = ctx.unique_name("sim2real-sched-ecslt-td-")
    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-sched-ecslt-')}"
    taskdef_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:1"
    role_arn = _ecs_role(ctx, ctx.client("iam"), taskdef_arn)

    when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=14)

    def request(launch_type: str) -> dict:
        return {
            "ScheduleExpression": f"at({when:%Y-%m-%dT%H:%M:%S})",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "State": "DISABLED",
            "Target": {
                "Arn": cluster_arn,
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": taskdef_arn,
                    "TaskCount": 1,
                    "LaunchType": launch_type,
                },
            },
        }

    good = ctx.unique_name("sim2real-sched-ecslt-ok-")
    _role_settled(lambda: sch.create_schedule(Name=good, **request("EXTERNAL")))
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=good), "ResourceNotFoundException"))
    ecs = sch.get_schedule(Name=good)["Target"]["EcsParameters"]
    assert ecs.get("LaunchType") == "EXTERNAL", f"stored LaunchType is {ecs.get('LaunchType')!r}"

    bad = ctx.unique_name("sim2real-sched-ecslt-bad-")
    try:
        created = sch.create_schedule(Name=bad, **request("FARGATE_SPOT"))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=bad), "ResourceNotFoundException"))
        raise AssertionError(f"LaunchType FARGATE_SPOT was accepted: {created!r}")
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'FARGATE_SPOT' at 'target.ecsParameters.launchType' "
        "failed to satisfy constraint: Member must satisfy enum value set: [FARGATE, EXTERNAL, EC2]",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    try:
        sch.get_schedule(Name=bad)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the refused schedule can be read back")
    assert gone == ("ResourceNotFoundException", f"Schedule {bad} does not exist."), (
        f"GetSchedule of the refused name answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
