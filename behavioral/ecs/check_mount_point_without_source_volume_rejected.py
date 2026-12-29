"""mount-point-without-source-volume-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mount-point-without-source-volume-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

# Registered only, never run: the AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")


def _error_of(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the register should have been refused, it returned {accepted!r}")


def _remove_revision(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    res = ecs.delete_task_definitions(taskDefinitions=[arn])
    assert not res.get("failures"), f"DeleteTaskDefinitions answered failures {res['failures']!r}"


def _with_mount(ecs, family: str, mount: dict):
    return ecs.register_task_definition(
        family=family,
        volumes=[{"name": "scratch"}],
        containerDefinitions=[{"name": "worker", "image": _IMAGE, "memory": 64,
                               "essential": True, "mountPoints": [mount]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A container mount point must name its sourceVolume: one that omits it is refused as an
    unknown volume even though the task declares a volume, and no revision is stored for it.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-ecs-mntsrc-")

    got = _error_of(lambda: _with_mount(ecs, family, {"containerPath": "/data"}))
    assert got == ("ClientException", "Unknown volume 'null'."), (
        f"a mount point without sourceVolume was refused with {got!r}")

    absent = _error_of(lambda: ecs.describe_task_definition(taskDefinition=family))
    assert absent == ("ClientException", "Unable to describe task definition."), (
        f"after the refusal the family describes as {absent!r}")

    # The legal neighbour: the same mount point naming the declared volume.
    good = _with_mount(ecs, family, {"sourceVolume": "scratch", "containerPath": "/data"})
    ctx.on_cleanup(lambda a=good["taskDefinitionArn"]: _remove_revision(ecs, a))
    assert good["revision"] == 1, f"the accepted register is revision {good['revision']!r}, not 1"

    read = ecs.describe_task_definition(taskDefinition=good["taskDefinitionArn"])["taskDefinition"]
    mounts = [(m.get("sourceVolume"), m.get("containerPath"))
              for m in read["containerDefinitions"][0]["mountPoints"]]
    assert mounts == [("scratch", "/data")], f"the stored container mounts {mounts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
