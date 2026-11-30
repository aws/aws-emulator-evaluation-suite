"""create-schedule-ecs-placement-constraint-unknown-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-placement-constraint-unknown-type-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]

_TRUST_NOT_YET = (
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


def _assumable_role(ctx, iam):
    """ARN of a role of the check's own that the scheduler service principal may assume."""
    name = ctx.unique_name("sim2real-pc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _outcome(call):
    """('ok', response) or (code, message): the role trust is retried while it propagates."""
    for attempt in range(8):
        try:
            return "ok", call()
        except ClientError as err:
            got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
            if got != _TRUST_NOT_YET:
                return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the new role never became assumable: still {_TRUST_NOT_YET!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSchedule refuses an ECS placement constraint whose type is outside distinctInstance
    and memberOf and stores nothing; the same request with memberOf is stored as sent.
    """
    iam = ctx.client("iam")
    sch = ctx.client("scheduler")
    role_arn = _assumable_role(ctx, iam)

    name = ctx.unique_name("sim2real-pc-")
    prefix = f"arn:aws:ecs:{ctx.region}:{ctx.account}"
    expression = "attribute:ecs.instance-type =~ t3.*"

    def _create(constraint):
        return sch.create_schedule(
            Name=name,
            ScheduleExpression="rate(7 days)",
            FlexibleTimeWindow={"Mode": "OFF"},
            State="DISABLED",
            Target={
                "Arn": f"{prefix}:cluster/{name}",
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": f"{prefix}:task-definition/{name}:1",
                    "PlacementConstraints": [constraint],
                },
            },
        )

    refused = _outcome(lambda: _create({"type": "spread", "expression": expression}))
    if refused[0] == "ok":
        ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'spread' at "
        "'target.ecsParameters.placementConstraints.1.member.type' failed to satisfy constraint: "
        "Member must satisfy enum value set: [memberOf, distinctInstance]",
    )
    assert refused == want, f"placement constraint type 'spread' gave {refused!r}, expected {want!r}"

    try:
        sch.get_schedule(Name=name)
        absent = ("ok", None)
    except ClientError as err:
        absent = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    assert absent == ("ResourceNotFoundException", f"Schedule {name} does not exist."), (
        f"after the refusal GetSchedule gave {absent!r}"
    )

    accepted = _outcome(lambda: _create({"type": "memberOf", "expression": expression}))
    assert accepted[0] == "ok", f"the same schedule with type memberOf was refused: {accepted!r}"
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))

    stored = sch.get_schedule(Name=name)["Target"]["EcsParameters"].get("PlacementConstraints")
    assert stored == [{"type": "memberOf", "expression": expression}], (
        f"GetSchedule returned placement constraints {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
