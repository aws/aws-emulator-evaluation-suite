"""task-cpu-outside-the-ec2-unit-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-cpu-outside-the-ec2-unit-range-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

# Registered only, never run: the AWS-published Amazon Linux 2023 image, pinned by digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_CPU_REFUSAL = ("Invalid 'cpu' setting for task. For more information, see the Troubleshooting "
                "section of the Amazon ECS Developer Guide.")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the register was expected to be refused but returned {out!r}")


def _retire(ecs, arn: str) -> None:
    """Deregister one revision, then delete it; a delete the service reports as failed raises."""
    ecs.deregister_task_definition(taskDefinition=arn)
    gone = ecs.delete_task_definitions(taskDefinitions=[arn])
    assert not gone.get("failures"), f"DeleteTaskDefinitions reported {gone['failures']!r}"


def _register(ecs, family: str, cpu: str):
    return ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        cpu=cpu,
        containerDefinitions=[{"name": "unit", "image": _IMAGE, "memory": 64, "essential": True}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EC2 task definition takes task cpu from 128 to 196608 units inclusive; 127 and 196609 are
    refused as an invalid task cpu setting and use up no revision number of the family.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-ecs-cpurange-")

    low = _register(ecs, family, "128")
    ctx.on_cleanup(lambda a=low["taskDefinitionArn"]: _retire(ecs, a))
    assert low["revision"] == 1 and low["cpu"] == "128", (
        f"the lower bound registered as revision {low['revision']!r} with cpu {low['cpu']!r}")

    for cpu in ("127", "196609"):
        got = _refused(lambda c=cpu: _register(ecs, family, c))
        assert got == ("ClientException", _CPU_REFUSAL), f"task cpu {cpu}: refused with {got!r}"

    high = _register(ecs, family, "196608")
    ctx.on_cleanup(lambda a=high["taskDefinitionArn"]: _retire(ecs, a))
    assert high["revision"] == 2, (
        f"the upper bound registered as revision {high['revision']!r}; the refused registers "
        "must not have taken a revision number")

    read = ecs.describe_task_definition(taskDefinition=f"{family}:2")["taskDefinition"]
    assert (read["cpu"], read["status"]) == ("196608", "ACTIVE"), (
        f"revision 2 reads back cpu {read['cpu']!r}, status {read['status']!r}")

    want = [low["taskDefinitionArn"], high["taskDefinitionArn"]]
    listed: list = []
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        listed = [a for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, sort="ASC") for a in page["taskDefinitionArns"]]
        if listed == want:
            break
        time.sleep(2)
    assert listed == want, f"the family lists {listed!r}; only the two accepted revisions belong"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
