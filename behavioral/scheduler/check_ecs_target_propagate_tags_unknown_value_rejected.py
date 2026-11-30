"""ecs-target-propagate-tags-unknown-value-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-propagate-tags-unknown-value-rejected"
GROUP = "negative-classes"
SERVICES = ["iam", "scheduler"]

_NOT_ASSUMABLE = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _forget_role(iam, role_name):
    """Remove the inline policy and then the role; a missing one is already gone."""
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ecs-run-task"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _ecs_invoker_role(ctx, iam, task_definition_arn):
    """A role EventBridge Scheduler may assume to run the one task definition."""
    role_name = ctx.unique_name("sim2real-behav-ptag-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _forget_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="ecs-run-task",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_definition_arn}],
        }),
    )
    return arn


def _while_role_settles(call):
    """Repeat ``call`` while the new role's trust is still unknown to the scheduler (IAM propagation)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _NOT_ASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refusal(call, on_success):
    """``(code, message)`` of the refusal ``call`` raises; a success is cleaned up and then fails."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _gone(sch, name):
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS target's PropagateTags accepts only TASK_DEFINITION: SERVICE, valid for ECS itself, is
    refused with the enum constraint message and no schedule is stored under the refused name.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-behav-ptag-c-')}"
    family = ctx.unique_name("sim2real-behav-ptag-td-")
    task_definition_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:1"
    role_arn = _ecs_invoker_role(ctx, iam, task_definition_arn)

    def _create(name, propagate):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": cluster_arn,
                "RoleArn": role_arn,
                "EcsParameters": {"TaskDefinitionArn": task_definition_arn, "PropagateTags": propagate},
            },
        )

    accepted = ctx.unique_name("sim2real-behav-ptag-ok-")
    _while_role_settles(lambda: _create(accepted, "TASK_DEFINITION"))
    ctx.on_cleanup(lambda: _gone(sch, accepted))
    stored = sch.get_schedule(Name=accepted)["Target"]["EcsParameters"]
    assert stored.get("PropagateTags") == "TASK_DEFINITION", (
        f"PropagateTags read back as {stored.get('PropagateTags')!r}, expected 'TASK_DEFINITION'"
    )

    refused = ctx.unique_name("sim2real-behav-ptag-no-")
    got = _refusal(lambda: _create(refused, "SERVICE"), lambda: ctx.on_cleanup(lambda: _gone(sch, refused)))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'SERVICE' at 'target.ecsParameters.propagateTags' failed "
        "to satisfy constraint: Member must satisfy enum value set: [TASK_DEFINITION]",
    )
    assert got == want, f"PropagateTags=SERVICE answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: sch.get_schedule(Name=refused), lambda: ctx.on_cleanup(lambda: _gone(sch, refused)))
    assert absent == ("ResourceNotFoundException", f"Schedule {refused} does not exist."), (
        f"GetSchedule on the refused name answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
