"""container-start-timeout-under-two-seconds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-start-timeout-under-two-seconds-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_WAITED_ON = "warmup"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _containers(start_timeout: int) -> list:
    return [
        {"name": _WAITED_ON, "image": _IMAGE, "essential": False, "memory": 128,
         "startTimeout": start_timeout, "command": ["true"]},
        {"name": "app", "image": _IMAGE, "essential": True, "memory": 128, "command": ["true"],
         "dependsOn": [{"containerName": _WAITED_ON, "condition": "COMPLETE"}]},
    ]


def _revisions(ecs, family: str) -> list:
    arns = []
    for page in ecs.get_paginator("list_task_definitions").paginate(
        familyPrefix=family, status="ACTIVE", sort="ASC"
    ):
        arns.extend(page["taskDefinitionArns"])
    return arns


def _settled(read, want, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; return the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value == want or time.monotonic() > deadline:
            return value
        time.sleep(2.0)


def _forget(ecs, arn: str):
    """Deregister then delete one revision; ECS answers an unknown revision with ClientException."""

    def undo() -> None:
        for step in (lambda: ecs.deregister_task_definition(taskDefinition=arn),
                     lambda: ecs.delete_task_definitions(taskDefinitions=[arn])):
            try:
                step()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ClientException":
                    raise

    return undo


def _start_timeout(ecs, arn: str):
    described = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    waited = [c for c in described["containerDefinitions"] if c["name"] == _WAITED_ON]
    assert len(waited) == 1, f"expected one {_WAITED_ON!r} container, got {waited!r}"
    return waited[0].get("startTimeout")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A container startTimeout under 2 seconds is refused at registration for Fargate and EC2
    alike, registering nothing, while 2, 120 and 121 register on Fargate and read back unchanged.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html
    """
    ecs = ctx.client("ecs")
    families = {"fargate": ctx.unique_name("sim2real-ecs-sttf-"),
                "ec2": ctx.unique_name("sim2real-ecs-stte-")}
    tag = [{"key": "sim2real", "value": families["fargate"]}]

    def register(kind: str, start_timeout: int):
        extra = ({"requiresCompatibilities": ["FARGATE"], "networkMode": "awsvpc",
                  "cpu": "256", "memory": "512"} if kind == "fargate"
                 else {"requiresCompatibilities": ["EC2"], "networkMode": "bridge"})
        return ecs.register_task_definition(
            family=families[kind], tags=tag, containerDefinitions=_containers(start_timeout),
            **extra,
        )["taskDefinition"]["taskDefinitionArn"]

    accepted = {}
    for seconds in (2, 120, 121):
        arn = register("fargate", seconds)
        ctx.on_cleanup(_forget(ecs, arn))
        accepted[seconds] = arn
    ec2_arn = register("ec2", 2)
    ctx.on_cleanup(_forget(ecs, ec2_arn))

    for seconds, arn in accepted.items():
        got = _start_timeout(ecs, arn)
        assert got == seconds, f"a Fargate startTimeout of {seconds} read back as {got!r}"
    assert _start_timeout(ecs, ec2_arn) == 2, "the EC2-only startTimeout of 2 did not read back"

    # Should a refused value register after all, its revision is still removed.
    for family in families.values():
        ctx.on_cleanup(lambda f=family: [_forget(ecs, a)() for a in _revisions(ecs, f)])
    expected = ("ClientException",
                f"Granular start timeout on container '{_WAITED_ON}' must be at least 2 seconds.")
    refusals = {(kind, seconds): _refusal(lambda k=kind, s=seconds: register(k, s))
                for kind in ("fargate", "ec2") for seconds in (1, 0)}
    for (kind, seconds), got in refusals.items():
        assert got == expected, f"a {kind} startTimeout of {seconds} was refused as {got!r}"

    fargate_listed = _settled(lambda: _revisions(ecs, families["fargate"]),
                              [accepted[2], accepted[120], accepted[121]])
    assert fargate_listed == [accepted[2], accepted[120], accepted[121]], (
        f"the Fargate family should hold only its 3 accepted revisions, got {fargate_listed!r}"
    )
    ec2_listed = _settled(lambda: _revisions(ecs, families["ec2"]), [ec2_arn])
    assert ec2_listed == [ec2_arn], (
        f"the EC2 family should hold only its accepted revision, got {ec2_listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
