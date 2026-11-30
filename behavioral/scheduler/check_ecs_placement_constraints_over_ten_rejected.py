"""ecs-placement-constraints-over-ten-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-placement-constraints-over-ten-rejected"
GROUP = "ecs-target-limits"
SERVICES = ["scheduler"]

_SCHEDULER_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_PROPAGATING = "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused and returned {result!r}")


def _constraints(count):
    """``count`` distinct memberOf constraints, one per instance-type family."""
    return [
        {"type": "memberOf", "expression": f"attribute:ecs.instance-type =~ m{n}.*"}
        for n in range(1, count + 1)
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS target keeps 10 placement constraints in order and refuses 11 with a
    ValidationException, creating no schedule for the refused request.
    """
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    role = ctx.unique_name("sim2real-placecap-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_SCHEDULER_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    def request(name, count):
        prefix = f"arn:aws:ecs:{ctx.region}:{ctx.account}"
        return {
            "Name": name,
            "State": "DISABLED",
            "ScheduleExpression": "rate(30 days)",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": f"{prefix}:cluster/{name}",
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": f"{prefix}:task-definition/{name}:2",
                    "LaunchType": "EC2",
                    "PlacementConstraints": _constraints(count),
                },
            },
        }

    ten = ctx.unique_name("sim2real-placecap-10-")
    # Retry only while IAM has not yet propagated the new role's trust policy.
    for attempt in range(10):
        try:
            scheduler.create_schedule(**request(ten, 10))
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _PROPAGATING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=ten), "ResourceNotFoundException"
    ))
    kept = scheduler.get_schedule(Name=ten)["Target"]["EcsParameters"]["PlacementConstraints"]
    assert kept == _constraints(10), f"ten placement constraints read back as {kept!r}"

    eleven = ctx.unique_name("sim2real-placecap-11-")
    # Registered first: a target that wrongly accepts the request still has its schedule removed.
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=eleven), "ResourceNotFoundException"
    ))
    got = _denial(lambda: scheduler.create_schedule(**request(eleven, 11)))
    rendered = ", ".join(
        f"PlacementConstraint(type={c['type']}, expression={c['expression']})"
        for c in _constraints(11)
    )
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{rendered}]' at 'target.ecsParameters.placementConstraints' failed to satisfy constraint: "
        "Member must have length less than or equal to 10",
    )
    assert got == want, f"eleven placement constraints were answered {got!r}, not {want!r}"

    got = _denial(lambda: scheduler.get_schedule(Name=eleven))
    want = ("ResourceNotFoundException", f"Schedule {eleven} does not exist.")
    assert got == want, f"the refused schedule read back as {got!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
