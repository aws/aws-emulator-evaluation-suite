"""register-task-definition-ipc-mode-outside-host-task-none-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-ipc-mode-outside-host-task-none-rejected"
GROUP = "task-definition-namespaces"
SERVICES = ["ecs"]


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an accepted call raises AssertionError."""
    try:
        accepted = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {accepted!r}")


def _retire(ecs, arn: str):
    """Deregister then delete one revision; a revision already gone is done."""

    def undo() -> None:
        state = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
        if state == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if state != "DELETE_IN_PROGRESS":
            ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


def _revisions(ecs, family: str) -> list:
    arns = []
    for status in ("ACTIVE", "INACTIVE"):
        pages = ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status
        )
        for page in pages:
            arns.extend(a for a in page["taskDefinitionArns"] if a.split("/")[-1].rsplit(":", 1)[0] == family)
    return sorted(arns)


def _listed_with(ctx, ecs, family: str, arn: str) -> list:
    """The family's revisions, read until ``arn`` appears; the list may trail a new register."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    stop_at = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        arns = _revisions(ecs, family)
        if arn in arns:
            return arns
        if time.monotonic() > stop_at:
            raise AssertionError(f"the registered revision never listed; the family lists {arns!r}")
        time.sleep(1.0)


def _retire_active(ecs, family: str):
    """Cleanup for a revision a refused request should never have kept: retire any active one."""

    def undo() -> None:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE"):
            for arn in page["taskDefinitionArns"]:
                if arn.split("/")[-1].rsplit(":", 1)[0] == family:
                    ecs.deregister_task_definition(taskDefinition=arn)
                    ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ipcMode host, task and none each register and read back on their revision, while shared,
    a value outside that set, is refused and consumes no revision number of the family.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ipc-enum-")
    image = f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family}:v1"

    def register(mode: str):
        return ecs.register_task_definition(
            family=family,
            networkMode="bridge",
            ipcMode=mode,
            containerDefinitions=[
                {"name": "app", "image": image, "memory": 128, "essential": True}
            ],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]

    # Positive control: host registers as the family's first revision.
    first = register("host")
    ctx.on_cleanup(_retire(ecs, first["taskDefinitionArn"]))
    assert first["revision"] == 1, f"the first ipcMode=host revision is {first['revision']!r}, expected 1"

    # The one break: a value outside host, task and none.
    ctx.on_cleanup(_retire_active(ecs, family))
    got = _refusal(lambda: register("shared"))
    expected = ("ClientException", "shared is not a valid value for ipcMode. The value must be one of [task,host,none]")
    assert got == expected, f"ipcMode=shared was refused with {got!r}, expected {expected!r}"

    # The refused request kept nothing: once the list shows revision 1, it shows nothing more.
    kept = _listed_with(ctx, ecs, family, first["taskDefinitionArn"])
    assert kept == [first["taskDefinitionArn"]], f"after the refusal the family holds {len(kept)} revision(s): {kept!r}"

    # The legal neighbours: task and none take the next revision numbers in turn.
    second = register("task")
    ctx.on_cleanup(_retire(ecs, second["taskDefinitionArn"]))
    third = register("none")
    ctx.on_cleanup(_retire(ecs, third["taskDefinitionArn"]))
    numbers = (second["revision"], third["revision"])
    assert numbers == (2, 3), f"task and none registered as revisions {numbers!r}, expected (2, 3)"

    read = {
        n: ecs.describe_task_definition(taskDefinition=f"{family}:{n}")["taskDefinition"].get("ipcMode")
        for n in (1, 2, 3)
    }
    assert read == {1: "host", 2: "task", 3: "none"}, f"the revisions read back ipcMode {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
