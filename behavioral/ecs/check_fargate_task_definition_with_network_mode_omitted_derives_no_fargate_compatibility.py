"""fargate-task-definition-with-network-mode-omitted-derives-no-fargate-compatibility."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "fargate-task-definition-with-network-mode-omitted-derives-no-fargate-compatibility"
GROUP = "task-definition"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-fargate-netmode"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A task definition registered with neither requiresCompatibilities nor networkMode carries no
    networkMode on read, yet derives bridge-mode compatibility (EC2, EXTERNAL); the identical
    definition with networkMode=awsvpc derives FARGATE and MANAGED_INSTANCES instead of EXTERNAL.
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RegisterTaskDefinition.html
    """
    ecs = ctx.client("ecs")
    plain_family = ctx.unique_name("sim2real-ecsnm-plain-")
    awsvpc_family = ctx.unique_name("sim2real-ecsnm-awsvpc-")
    ctx.on_cleanup(lambda: _drop_family(ecs, plain_family))
    ctx.on_cleanup(lambda: _drop_family(ecs, awsvpc_family))
    containers = [{"name": "app", "image": _IMAGE, "essential": True}]

    plain = ecs.register_task_definition(family=plain_family, cpu="256", memory="512", tags=_TAGS,
                                          containerDefinitions=containers)["taskDefinition"]
    awsvpc = ecs.register_task_definition(family=awsvpc_family, cpu="256", memory="512", tags=_TAGS,
                                          networkMode="awsvpc",
                                          containerDefinitions=containers)["taskDefinition"]

    read_plain = ecs.describe_task_definition(taskDefinition=plain["taskDefinitionArn"])["taskDefinition"]
    read_awsvpc = ecs.describe_task_definition(taskDefinition=awsvpc["taskDefinitionArn"])["taskDefinition"]

    assert "networkMode" not in read_plain, (
        f"an omitted networkMode must stay omitted on read, got {read_plain['networkMode']!r}")
    plain_compat = set(read_plain["compatibilities"])
    awsvpc_compat = set(read_awsvpc["compatibilities"])
    assert plain_compat == {"EC2", "EXTERNAL"}, (
        f"a bridge-mode definition must derive EC2- and EXTERNAL-compatible only, got "
        f"{sorted(plain_compat)!r}")
    assert awsvpc_compat == {"EC2", "FARGATE", "MANAGED_INSTANCES"}, (
        f"an awsvpc definition must derive EC2-, FARGATE- and MANAGED_INSTANCES-compatible, got "
        f"{sorted(awsvpc_compat)!r}")


def _drop_family(ecs, family: str) -> None:
    """Retire and delete every revision of this check's own family."""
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
