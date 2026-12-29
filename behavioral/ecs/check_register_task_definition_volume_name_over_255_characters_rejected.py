"""register-task-definition-volume-name-over-255-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-volume-name-over-255-characters-rejected"
GROUP = "task-definitions"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_LIMIT = 255
_MOUNT_PATH = "/scratch"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the register call was accepted, it should be refused: {result!r}")


def _volume_name(length: int) -> str:
    """A name of ``length`` characters drawn from every allowed class: cases, digits, - and _."""
    alphabet = "Ab3-x_Z9"
    return (alphabet * (length // len(alphabet) + 1))[:length]


def _taskdef(family: str, volume: str) -> dict:
    return {
        "family": family,
        "volumes": [{"name": volume}],
        "containerDefinitions": [
            {
                "name": "app",
                "image": _IMAGE,
                "essential": True,
                "memory": 64,
                "mountPoints": [{"sourceVolume": volume, "containerPath": _MOUNT_PATH}],
            }
        ],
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
    """A task definition volume name may hold up to 255 allowed characters: 255 registers and
    mounts by that exact name, while 256 is refused and adds no revision to the family.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Volume.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-ecs-volname-")
    at_limit = _volume_name(_LIMIT)
    over = _volume_name(_LIMIT + 1)
    assert len(at_limit) == _LIMIT and len(over) == _LIMIT + 1

    td = ecs.register_task_definition(**_taskdef(family, at_limit))["taskDefinition"]
    ctx.on_cleanup(_drop(ecs, td["taskDefinitionArn"]))
    assert td["revision"] == 1, f"the control registered as revision {td.get('revision')!r}"

    described = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])
    stored = described["taskDefinition"]
    names = [v["name"] for v in stored["volumes"]]
    assert names == [at_limit], (
        f"the stored volume names have lengths {[len(n) for n in names]!r}, expected one of {_LIMIT}"
        " equal to the name sent"
    )
    mounts = stored["containerDefinitions"][0]["mountPoints"]
    assert [(m["sourceVolume"], m["containerPath"]) for m in mounts] == [(at_limit, _MOUNT_PATH)], (
        f"the mount point does not reference the {_LIMIT}-character volume: {mounts!r}"
    )

    got = _refusal(lambda: ecs.register_task_definition(**_taskdef(family, over)))
    want = ("ClientException", f"volume.name should be {_LIMIT} characters or less.")
    assert got == want, f"a {_LIMIT + 1}-character volume name gave {got!r}, expected {want!r}"

    arns = _revisions(ecs, family, {td["taskDefinitionArn"]})
    assert arns == [td["taskDefinitionArn"]], (
        f"after the refusal the family lists {len(arns)} revision(s), expected only revision 1"
    )
    latest = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    assert latest["revision"] == 1, (
        f"the bare family resolves to revision {latest.get('revision')!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
