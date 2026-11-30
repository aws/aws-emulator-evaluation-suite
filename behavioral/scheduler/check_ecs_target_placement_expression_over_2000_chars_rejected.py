"""ecs-target-placement-expression-over-2000-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-target-placement-expression-over-2000-chars-rejected"
GROUP = "negative-classes"
SERVICES = ["iam", "scheduler"]

_ASSUME_NOT_YET = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _expression(length):
    """A memberOf cluster-query expression padded to exactly ``length`` characters."""
    head = "attribute:sim2real.zone == "
    return head + "z" * (length - len(head))


def _delete_role(iam, role_name):
    for op in (
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="placed-task"),
        lambda: iam.delete_role(RoleName=role_name),
    ):
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _delete_schedule(sch, name):
    try:
        sch.delete_schedule(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _once_assumable(call):
    """Call through IAM propagation of a fresh role's trust: bounded attempts, growing pauses."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _ASSUME_NOT_YET or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _answer_of_refusal(call, on_success):
    """``(code, message)`` raised by ``call``; if it succeeds, its cleanup is registered and this fails."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success()
    raise AssertionError(f"expected a refusal but the call returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A placement constraint expression on an ECS target holds at most 2000 characters: one of
    exactly 2000 is stored unchanged, one of 2001 is refused and stores no schedule.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    cluster_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{ctx.unique_name('sim2real-behav-pcx-c-')}"
    task_definition_arn = (
        f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{ctx.unique_name('sim2real-behav-pcx-td-')}:1"
    )

    role_name = ctx.unique_name("sim2real-behav-pcx-")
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
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="placed-task",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ecs:RunTask", "Resource": task_definition_arn}],
        }),
    )

    def _create(name, expression):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": cluster_arn,
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": task_definition_arn,
                    "PlacementConstraints": [{"type": "memberOf", "expression": expression}],
                },
            },
        )

    at_limit = _expression(2000)
    held = ctx.unique_name("sim2real-behav-pcx-ok-")
    _once_assumable(lambda: _create(held, at_limit))
    ctx.on_cleanup(lambda: _delete_schedule(sch, held))
    constraints = sch.get_schedule(Name=held)["Target"]["EcsParameters"]["PlacementConstraints"]
    assert constraints == [{"type": "memberOf", "expression": at_limit}], (
        f"the stored constraint is {[(c.get('type'), len(c.get('expression', ''))) for c in constraints]!r} "
        "(type, expression length), expected [('memberOf', 2000)]"
    )

    past_limit = _expression(2001)
    dropped = ctx.unique_name("sim2real-behav-pcx-no-")
    got = _answer_of_refusal(
        lambda: _create(dropped, past_limit), lambda: ctx.on_cleanup(lambda: _delete_schedule(sch, dropped))
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at "
        "'target.ecsParameters.placementConstraints.1.member.expression' failed to satisfy constraint: "
        "Member must have length less than or equal to 2000",
    )
    assert got == want, (
        f"a 2001-character expression answered code {got[0]!r} with a {len(got[1])}-character message "
        f"{got[1][-160:]!r}, expected {want[0]!r} ending {want[1][-160:]!r}"
    )
    absent = _answer_of_refusal(
        lambda: sch.get_schedule(Name=dropped), lambda: ctx.on_cleanup(lambda: _delete_schedule(sch, dropped))
    )
    assert absent == ("ResourceNotFoundException", f"Schedule {dropped} does not exist."), (
        f"GetSchedule on the refused name answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
