"""task-memory-that-is-not-a-size-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-memory-that-is-not-a-size-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

# Registered only, never run: the AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) pair ``fn`` is refused with; raises when ``fn`` is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the register was accepted: {answer!r}")


def _deregister_and_delete(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    out = ecs.delete_task_definitions(taskDefinitions=[arn])
    assert not out.get("failures"), f"DeleteTaskDefinitions failures: {out['failures']!r}"


def _definition(ecs, family: str, memory: str):
    return ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        memory=memory,
        containerDefinitions=[{"name": "sized", "image": _IMAGE, "memoryReservation": 32,
                               "essential": True}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Task memory written as a GB string is stored in MiB, while a value that is neither MiB nor
    GB is refused as an invalid parameter, a refusal distinct from the task cpu one.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-ecs-tmem-")

    first = _definition(ecs, family, "1 GB")
    ctx.on_cleanup(lambda a=first["taskDefinitionArn"]: _deregister_and_delete(ecs, a))
    assert (first["revision"], first["memory"]) == (1, "1024"), (
        f"'1 GB' registered as revision {first['revision']!r} with memory {first['memory']!r}")

    got = _refusal(lambda: _definition(ecs, family, "lots"))
    assert got == ("InvalidParameterException", "Invalid 'memory' setting for task."), (
        f"task memory 'lots' was refused with {got!r}")

    second = _definition(ecs, family, "2048")
    ctx.on_cleanup(lambda a=second["taskDefinitionArn"]: _deregister_and_delete(ecs, a))
    assert second["revision"] == 2, (
        f"the next accepted register is revision {second['revision']!r}; the refused one must not "
        "have used a revision number")

    read = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    assert (read["memory"], read["status"]) == ("1024", "ACTIVE"), (
        f"revision 1 reads back memory {read['memory']!r}, status {read['status']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
