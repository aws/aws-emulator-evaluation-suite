"""ecs-target-security-group-entry-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-security-group-entry-length-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["iam", "scheduler"]

_SG_PATH = "target.ecsParameters.networkConfiguration.awsvpcConfiguration.securityGroups"
_TRUST_PENDING = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _remove_role(iam, role_name):
    """Inline policy first, then the role; NoSuchEntity is the only answer taken as already gone."""
    for action in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="awsvpc-task"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _remove_schedule(sch, name):
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _after_trust_settles(call):
    """Retry ``call`` with bounded backoff only while IAM has not yet propagated the role's trust."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _TRUST_PENDING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _rejection(call, on_success):
    """``(code, message)`` the call is rejected with; an acceptance registers its cleanup, then fails."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"the call should have been rejected but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Each awsvpc SecurityGroups entry of an ECS target is 1 to 1000 characters: entries of 1 and
    1000 characters are stored as sent, while an empty entry and a 1001-character one are refused.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    # An empty string never leaves botocore with parameter validation on; the service must refuse it.
    raw_sch = ctx.client("scheduler", config=Config(parameter_validation=False))

    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-behav-sgl-c-')}"
    task_definition_arn = (
        f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{ctx.unique_name('sim2real-behav-sgl-td-')}:1"
    )
    role_name = ctx.unique_name("sim2real-behav-sgl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="awsvpc-task",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_definition_arn}],
        }),
    )

    def _create(client, name, groups):
        return client.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": cluster_arn,
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": task_definition_arn,
                    "LaunchType": "FARGATE",
                    "NetworkConfiguration": {
                        "awsvpcConfiguration": {"Subnets": ["subnet-0a1b2c3d4e5f60718"], "SecurityGroups": groups}
                    },
                },
            },
        )

    shortest, longest = "g", "s" * 1000
    stored_name = ctx.unique_name("sim2real-behav-sgl-ok-")
    _after_trust_settles(lambda: _create(sch, stored_name, [shortest, longest]))
    ctx.on_cleanup(lambda: _remove_schedule(sch, stored_name))
    vpc = sch.get_schedule(Name=stored_name)["Target"]["EcsParameters"]["NetworkConfiguration"]["awsvpcConfiguration"]
    lengths = sorted(len(g) for g in vpc["SecurityGroups"])
    assert lengths == [1, 1000], f"stored security group entry lengths are {lengths!r}, expected [1, 1000]"
    assert set(vpc["SecurityGroups"]) == {shortest, longest}, "the stored security group entries differ from those sent"

    for label, entry in (("empty", ""), ("1001-character", "s" * 1001)):
        name = ctx.unique_name("sim2real-behav-sgl-no-")
        got = _rejection(
            lambda n=name, e=entry: _create(raw_sch, n, [e]),
            lambda n=name: ctx.on_cleanup(lambda: _remove_schedule(sch, n)),
        )
        # The refusal names both length bounds, whichever one the entry broke.
        want = (
            "ValidationException",
            f"1 validation error detected: Value '[{entry}]' at '{_SG_PATH}' failed to satisfy constraint: "
            "Member must satisfy constraint: [Member must have length less than or equal to 1000, "
            "Member must have length greater than or equal to 1]",
        )
        assert got == want, f"an {label} security group entry answered {got!r}, expected {want!r}"
        absent = _rejection(
            lambda n=name: sch.get_schedule(Name=n), lambda n=name: ctx.on_cleanup(lambda: _remove_schedule(sch, n))
        )
        assert absent == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
            f"GetSchedule after the {label} entry was refused answered {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
