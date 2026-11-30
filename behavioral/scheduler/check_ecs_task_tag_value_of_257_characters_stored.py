"""ecs-task-tag-value-of-257-characters-stored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-task-tag-value-of-257-characters-stored"
GROUP = "ecs-target-limits"
SERVICES = ["scheduler"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "scheduler.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_NOT_YET_ASSUMABLE = (
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role."
)
_TAG_KEY = "costcentre"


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


def _request(ctx, name, role_arn, value):
    """A disabled ECS-target schedule whose task tags hold one key with ``value``."""
    ecs_arn = f"arn:aws:ecs:{ctx.region}:{ctx.account}"
    return {
        "Name": name,
        "State": "DISABLED",
        "ScheduleExpression": "rate(14 days)",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": f"{ecs_arn}:cluster/{name}-c",
            "RoleArn": role_arn,
            "EcsParameters": {
                "TaskDefinitionArn": f"{ecs_arn}:task-definition/{name}-td:3",
                "Tags": [{_TAG_KEY: value}],
            },
        },
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSchedule stores an ECS target's task tag value of 256 and of 257 characters
    unchanged, so GetSchedule returns each value exactly as it was sent.
    """
    iam = ctx.client("iam")
    sched = ctx.client("scheduler")

    role = ctx.unique_name("sim2real-ecstag-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    first = ctx.unique_name("sim2real-ecstag-256-")
    value_256 = ("v" + first + "w" * 256)[:256]
    # IAM propagation: the new trust policy is not visible to the service straight away.
    for attempt in range(10):
        try:
            sched.create_schedule(**_request(ctx, first, role_arn, value_256))
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _NOT_YET_ASSUMABLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: sched.delete_schedule(Name=first), "ResourceNotFoundException"
    ))

    second = ctx.unique_name("sim2real-ecstag-257-")
    value_257 = value_256 + "x"
    ctx.on_cleanup(_teardown(
        lambda: sched.delete_schedule(Name=second), "ResourceNotFoundException"
    ))
    sched.create_schedule(**_request(ctx, second, role_arn, value_257))

    for name, value in ((first, value_256), (second, value_257)):
        read = sched.get_schedule(Name=name)["Target"]["EcsParameters"].get("Tags")
        assert read == [{_TAG_KEY: value}], (
            f"a {len(value)}-character task tag value read back as {read!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
