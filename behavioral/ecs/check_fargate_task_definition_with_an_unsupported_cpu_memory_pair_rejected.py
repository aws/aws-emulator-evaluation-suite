"""fargate-task-definition-with-an-unsupported-cpu-memory-pair-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "fargate-task-definition-with-an-unsupported-cpu-memory-pair-rejected"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FARGATE task definition of 1024 CPU / 1024 MiB is refused with the exact size-table
    message and mints no revision; the family's own 1024 / 2048 pair registers revision 1 -- the
    control that the refusal is about the PAIR, not the family or the container.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-flint-motion-")
    ctx.on_cleanup(_deregister_family(ctx, family))
    common = {"family": family, "requiresCompatibilities": ["FARGATE"], "networkMode": "awsvpc",
              "containerDefinitions": [_container()], "tags": _TAGS}
    code, message = _error(lambda: ecs.register_task_definition(cpu="1024", memory="1024", **common))
    assert code == "ClientException", f"1024 CPU / 1024 MiB on FARGATE should be refused ClientException, got {code!r}"
    want = ("No Fargate configuration exists for given values: 1024 CPU, 1024 memory. "
            "See the Amazon ECS documentation for the valid values.")
    assert message == want, f"1024 CPU / 1024 MiB refusal message: expected {want!r}, got {message!r}"
    listed = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert listed == [], f"the refused registration left revisions behind: {listed!r}"

    td = ecs.register_task_definition(cpu="1024", memory="2048", **common)["taskDefinition"]
    assert (td["revision"], td["cpu"], td["memory"]) == (1, "1024", "2048"), (
        f"the control 1024 / 2048 should register revision 1, got "
        f"{(td.get('revision'), td.get('cpu'), td.get('memory'))!r}"
    )


_IMAGE = "public.ecr.aws/aws-cli/aws-cli:latest"
_TAGS = [{"key": "sim2real:managed", "value": "true"}, {"key": "sim2real:check", "value": CHECK}]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _container(name: str = "HLSProcess") -> dict:
    return {"name": name, "image": _IMAGE, "essential": True}


def _deregister_family(ctx, family: str):
    """Deregister then delete every revision of `family`; a failed delete raises."""
    def _go():
        ecs = ctx.client("ecs")
        arns = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]
        for arn in arns:
            ecs.deregister_task_definition(taskDefinition=arn)
        if arns:
            ecs.delete_task_definitions(taskDefinitions=arns)
    return _go


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
