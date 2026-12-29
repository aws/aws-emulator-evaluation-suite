"""ephemeral-storage-on-an-ec2-only-task-definition-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ephemeral-storage-on-an-ec2-only-task-definition-rejected"
GROUP = "task-definitions"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_GIB = 30


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the register call was accepted, it should be refused: {result!r}")


def _taskdef(family: str, compat: str) -> dict:
    return {
        "family": family,
        "requiresCompatibilities": [compat],
        "networkMode": "awsvpc",
        "cpu": "256",
        "memory": "512",
        "ephemeralStorage": {"sizeInGiB": _GIB},
        "containerDefinitions": [{"name": "app", "image": _IMAGE, "essential": True}],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


def _revisions(ecs, family: str, want: set) -> list:
    """The family's listed revision ARNs once they equal ``want`` (a list may lag a write);
    a list that still differs after 30 s raises."""
    deadline = time.monotonic() + 30.0
    while True:
        arns = [
            arn
            for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
            for arn in page["taskDefinitionArns"]
        ]
        if set(arns) == want:
            return arns
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the family's list did not converge in 30 s: it lists revisions "
                f"{sorted(a.rsplit(':', 1)[-1] for a in arns)!r}, expected {len(want)} revision(s)"
            )
        time.sleep(1.0)


def _drop(ecs, arn: str):
    """Deregister then delete one revision; any refusal raises."""

    def undo() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
        if failures:
            raise AssertionError(f"deleting a revision failed: {failures!r}")

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ephemeralStorage expands storage only for Fargate-hosted tasks: a FARGATE task definition
    keeps the requested size, and the same body requiring EC2 is refused, adding no revision.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-storage.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-ecs-ephec2-")

    td = ecs.register_task_definition(**_taskdef(family, "FARGATE"))["taskDefinition"]
    ctx.on_cleanup(_drop(ecs, td["taskDefinitionArn"]))
    stored = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])["taskDefinition"]
    assert stored.get("ephemeralStorage") == {"sizeInGiB": _GIB}, (
        f"the FARGATE control stored ephemeralStorage {stored.get('ephemeralStorage')!r}"
    )

    got = _refusal(lambda: ecs.register_task_definition(**_taskdef(family, "EC2")))
    want = ("ClientException", "Tasks using the EC2 launch type do not support EphemeralStorage.")
    assert got == want, f"EC2 with ephemeralStorage gave {got!r}, expected {want!r}"

    arns = _revisions(ecs, family, {td["taskDefinitionArn"]})
    assert arns == [td["taskDefinitionArn"]], (
        f"after the refusal the family lists {len(arns)} revision(s), expected only revision 1"
    )
    latest = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    assert (latest["revision"], latest["requiresCompatibilities"]) == (1, ["FARGATE"]), (
        f"the bare family resolves to revision {latest.get('revision')!r} requiring "
        f"{latest.get('requiresCompatibilities')!r}, expected revision 1 requiring FARGATE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
