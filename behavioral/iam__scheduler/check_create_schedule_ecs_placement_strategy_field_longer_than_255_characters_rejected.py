"""create-schedule-ecs-placement-strategy-field-longer-than-255-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-schedule-ecs-placement-strategy-field-longer-than-255-characters-rejected"
GROUP = "ecs-target"
SERVICES = ["iam", "scheduler"]

_TRUST_NOT_VISIBLE = (
    "ValidationException",
    "The execution role you provide must allow AWS EventBridge Scheduler to assume the role.",
)


def _teardown(undo, *not_found: str):
    """Undo at cleanup, treating only ``not_found`` codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """Error code and message raised by ``fn``; succeeding is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been rejected, it returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ECS target's PlacementStrategy field of 255 characters is stored as sent, and one of
    256 characters is refused with the field's length constraint and creates no schedule."""
    iam = ctx.client("iam")
    scheduler = ctx.client("scheduler")

    role = ctx.unique_name("sim2real-psf-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "scheduler.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-psf-")
    cluster = f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{stem}"
    task_definition = f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{stem}:3"
    field_255 = "attribute:" + "z" * 245
    field_256 = field_255 + "z"

    def request(name: str, field: str) -> dict:
        return {
            "Name": name,
            "State": "DISABLED",
            "ScheduleExpression": "at(2099-06-01T00:00:00)",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "Target": {
                "Arn": cluster,
                "RoleArn": role_arn,
                "EcsParameters": {
                    "TaskDefinitionArn": task_definition,
                    "LaunchType": "EC2",
                    "PlacementStrategy": [{"type": "spread", "field": field}],
                },
            },
        }

    accepted = f"{stem}-ok"
    # The role's trust policy reaches the service a little after CreateRole returns.
    for attempt in range(10):
        try:
            scheduler.create_schedule(**request(accepted, field_255))
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != _TRUST_NOT_VISIBLE or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: scheduler.delete_schedule(Name=accepted), "ResourceNotFoundException"
    ))
    stored = scheduler.get_schedule(Name=accepted)["Target"]["EcsParameters"]["PlacementStrategy"]
    assert stored == [{"type": "spread", "field": field_255}], (
        f"the stored PlacementStrategy is {stored!r}, expected the 255-character spread field"
    )

    refused = f"{stem}-long"
    code, message = _rejection(
        lambda: scheduler.create_schedule(**request(refused, field_256))
    )
    assert code == "ValidationException", f"a 256-character field was refused with {code!r}"
    assert message == (
        f"1 validation error detected: Value '{field_256}' at "
        f"'target.ecsParameters.placementStrategy.1.member.field' failed to satisfy "
        f"constraint: Member must have length less than or equal to 255"
    ), f"unexpected message for a 256-character field: {message!r}"

    gone = _rejection(lambda: scheduler.get_schedule(Name=refused))
    assert gone == ("ResourceNotFoundException", f"Schedule {refused} does not exist."), (
        f"reading the refused schedule answered {gone!r}, expected it not to exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
