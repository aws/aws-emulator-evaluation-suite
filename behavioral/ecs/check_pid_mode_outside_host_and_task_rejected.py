"""pid-mode-outside-host-and-task-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pid-mode-outside-host-and-task-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

_MARK = [{"key": "sim2real", "value": "ecs-pid-mode"}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the register was accepted, expected a refusal: {answer!r}")


def _register(ecs, family: str, image: str, pid_mode: str) -> dict:
    return ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge", pidMode=pid_mode,
        containerDefinitions=[{"name": "probe", "image": image, "memory": 128, "essential": True}],
        tags=_MARK)["taskDefinition"]


def _revisions(ecs, family: str, status: str) -> list[str]:
    arns: list[str] = []
    for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status):
        arns.extend(page["taskDefinitionArns"])
    return arns


def _revision_number(ctx, family: str, arn: str) -> int:
    """The revision of a task definition ARN that must belong to this family in this account."""
    shape = rf"arn:[^:]+:ecs:{ctx.region}:{ctx.account}:task-definition/{re.escape(family)}"
    found = re.fullmatch(shape + r":(\d+)", arn)
    assert found, (f"a task definition ARN is not of the family's form; its resource part reads "
                   f"{arn.split(':', 5)[-1]!r}")
    return int(found.group(1))


def _numbers_once_listed(ctx, ecs, family: str, want: set[int]) -> list[int]:
    """The family's active revision numbers, read until every wanted one is listed; bounded."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while True:
        numbers = sorted(_revision_number(ctx, family, a)
                         for a in _revisions(ecs, family, "ACTIVE"))
        if want <= set(numbers):
            return numbers
        if time.monotonic() > deadline:
            raise AssertionError(f"active revisions never included {sorted(want)!r}: {numbers!r}")
        time.sleep(1.0)


def _drop_family(ecs, family: str) -> None:
    """Deregister and delete every revision of the family; a delete failure raises."""
    for arn in _revisions(ecs, family, "ACTIVE"):
        ecs.deregister_task_definition(taskDefinition=arn)
    every = _revisions(ecs, family, "INACTIVE")
    if every:
        failed = ecs.delete_task_definitions(taskDefinitions=every).get("failures", [])
        if failed:
            raise RuntimeError(f"deleting the revisions of {family} failed: {failed!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An EC2 task definition takes pidMode host or task, each read back as sent, while any other
    value is refused and mints no revision of the family.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-pidmode-")
    # The image is named only; registering a task definition never pulls it.
    image = f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family.lower()}:1"
    ctx.on_cleanup(lambda: _drop_family(ecs, family))

    host = _register(ecs, family, image, "host")
    shared = _register(ecs, family, image, "task")
    assert (host["revision"], shared["revision"]) == (1, 2), (
        f"host then task should mint revisions 1 and 2, got "
        f"{(host['revision'], shared['revision'])!r}")
    numbered = [_revision_number(ctx, family, d["taskDefinitionArn"]) for d in (host, shared)]
    assert numbered == [1, 2], f"the two ARNs should end in revisions 1 and 2: {numbered!r}"

    got = _refusal(lambda: _register(ecs, family, image, "container"))
    want = ("ClientException",
            "container is not a valid value for pidMode. The value must be one of [task,host]")
    assert got == want, f"pidMode 'container': got {got!r}, expected {want!r}"

    # The refused register took no revision number: the next accepted one is revision 3.
    after = _register(ecs, family, image, "task")
    assert after["revision"] == 3, (
        f"the register after the refusal should mint revision 3, got {after['revision']!r}")
    suffix = _revision_number(ctx, family, after["taskDefinitionArn"])
    assert suffix == 3, f"revision 3's ARN should end in :3, ends in :{suffix!r}"

    active = _numbers_once_listed(ctx, ecs, family, {1, 2, 3})
    assert active == [1, 2, 3], f"the family should hold revisions 1 to 3, lists {active!r}"
    modes = [ecs.describe_task_definition(taskDefinition=f"{family}:{n}")["taskDefinition"]
             .get("pidMode") for n in (1, 2, 3)]
    assert modes == ["host", "task", "task"], (
        f"revisions 1 to 3 should read pidMode host, task, task: {modes!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
