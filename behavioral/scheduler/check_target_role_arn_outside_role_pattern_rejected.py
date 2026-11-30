"""target-role-arn-outside-role-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "target-role-arn-outside-role-pattern-rejected"
GROUP = "negative-classes"
SERVICES = ["iam", "scheduler"]

_ROLE_PATTERN = r"arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@\/-]+"
_UNTRUSTED_YET = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _drop_role(iam, role_name):
    """Detach the inline grant, then delete the role; NoSuchEntity means it is already gone."""
    for step in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="run-one-task"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _drop_schedule(sch, name):
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _first_settled(call):
    """Run ``call``, waiting out IAM propagation of the new role's trust with bounded backoff."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _UNTRUSTED_YET or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _refused(call, on_success):
    """The ``(code, message)`` ``call`` is refused with; an acceptance is cleaned up, then fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Target.RoleArn must be an IAM role ARN: the same ARN naming a user instead of a role is refused
    with the regular-expression constraint message, while the role's own ARN is accepted and stored.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-behav-rarn-c-')}"
    task_definition_arn = (
        f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{ctx.unique_name('sim2real-behav-rarn-td-')}:1"
    )

    role_name = ctx.unique_name("sim2real-behav-rarn-")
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
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="run-one-task",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_definition_arn}],
        }),
    )

    def _create(name, arn):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": cluster_arn,
                "RoleArn": arn,
                "EcsParameters": {"TaskDefinitionArn": task_definition_arn},
            },
        )

    kept = ctx.unique_name("sim2real-behav-rarn-ok-")
    _first_settled(lambda: _create(kept, role_arn))
    ctx.on_cleanup(lambda: _drop_schedule(sch, kept))
    stored_arn = sch.get_schedule(Name=kept)["Target"]["RoleArn"]
    assert stored_arn == role_arn, f"the stored RoleArn is {stored_arn!r}, expected the role's own ARN"

    user_arn = role_arn.replace(":role/", ":user/", 1)
    assert user_arn != role_arn, f"the role ARN {role_arn!r} has no ':role/' segment to replace"
    turned_away = ctx.unique_name("sim2real-behav-rarn-no-")
    got = _refused(lambda: _create(turned_away, user_arn), lambda: ctx.on_cleanup(lambda: _drop_schedule(sch, turned_away)))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{user_arn}' at 'target.roleArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ROLE_PATTERN}",
    )
    assert got == want, f"a user ARN as Target.RoleArn answered {got!r}, expected {want!r}"

    missing = _refused(
        lambda: sch.get_schedule(Name=turned_away), lambda: ctx.on_cleanup(lambda: _drop_schedule(sch, turned_away))
    )
    assert missing == ("ResourceNotFoundException", f"Schedule {turned_away} does not exist."), (
        f"GetSchedule on the refused name answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
