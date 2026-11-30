"""host-network-mode-port-mapping-mirrors-the-container-port."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "host-network-mode-port-mapping-mirrors-the-container-port"
GROUP = "task-definition"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-host-ports"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under the host network mode an omitted hostPort is stored equal to the containerPort, and a
    hostPort that differs from it is refused without consuming a revision, since host-mode
    containers bind the instance's own ports.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PortMapping.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecshost-")
    ctx.on_cleanup(lambda: _drop_family(ecs, family))

    def register(mapping: dict) -> dict:
        return ecs.register_task_definition(
            family=family, networkMode="host", requiresCompatibilities=["EC2"], tags=_TAGS,
            containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128,
                                   "essential": True, "portMappings": [mapping]}],
        )["taskDefinition"]

    got = _error(lambda: register({"containerPort": 8080, "hostPort": 9090, "protocol": "tcp"}))
    expected = ("ClientException",
                "When networkMode=host, the host ports and container ports in port mappings must "
                "match.")
    assert got == expected, f"host mode with hostPort 9090 for 8080: {got!r}, expected {expected!r}"
    left = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert left == [], f"the refused registration left {left!r}"

    arn = register({"containerPort": 8080, "protocol": "tcp"})["taskDefinitionArn"]
    read = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    assert (read["revision"], read["networkMode"]) == (1, "host"), (
        f"the control must be revision 1 in host mode, got {(read['revision'], read['networkMode'])!r}")
    mappings = read["containerDefinitions"][0]["portMappings"]
    assert mappings == [{"containerPort": 8080, "hostPort": 8080, "protocol": "tcp"}], (
        f"an omitted hostPort must mirror the container port under host mode, got {mappings!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _drop_family(ecs, family: str) -> None:
    """Retire and delete every revision of this check's own family, including any accepted refusal."""
    for status in ("ACTIVE", "INACTIVE"):
        arns = ecs.list_task_definitions(familyPrefix=family, status=status)["taskDefinitionArns"]
        for arn in arns:
            if status == "ACTIVE":
                ecs.deregister_task_definition(taskDefinition=arn)
        if arns:
            ecs.delete_task_definitions(taskDefinitions=arns)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
