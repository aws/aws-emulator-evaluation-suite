"""ecsdeploy-fargate-cpu-memory-mismatch-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-fargate-cpu-memory-mismatch-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecs"]

_CONTAINERS = [{"name": "service", "image": "public.ecr.aws/docker/library/busybox:1.36",
               "essential": True}]
_TAGS = [{"key": "sim2real", "value": "ecsdeploy-cpumem"}]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Fargate refuses a task-level cpu/memory pair outside its size table (2048 CPU / 1024 MiB,
    both individually valid) with the exact message and no revision minted; EC2, which carries no
    such table, accepts the identical pair, and the valid Fargate pair registers behind it.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecsdeploy-td-")
    ctx.on_cleanup(_deregister_family(ctx, family))

    def register(compat: str, memory: str):
        return ecs.register_task_definition(
            family=family, cpu="2048", memory=memory, networkMode="awsvpc",
            requiresCompatibilities=[compat], containerDefinitions=_CONTAINERS, tags=_TAGS)

    code, message = _error(lambda: register("FARGATE", "1024"))
    assert code == "ClientException", f"2048 CPU / 1024 MiB is not a Fargate size; got {code!r}"
    want = ("No Fargate configuration exists for given values: 2048 CPU, 1024 memory. "
            "See the Amazon ECS documentation for the valid values.")
    assert message == want, f"refusal message: expected {want!r}, got {message!r}"
    assert ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"] == [], (
        "the refused Fargate registration left a revision")

    ec2_arn = register("EC2", "1024")["taskDefinition"]["taskDefinitionArn"]
    fargate_arn = register("FARGATE", "4096")["taskDefinition"]["taskDefinitionArn"]

    ec2_td = ecs.describe_task_definition(taskDefinition=ec2_arn)["taskDefinition"]
    assert (ec2_td["cpu"], ec2_td["memory"], ec2_td["revision"]) == ("2048", "1024", 1), (
        "EC2 carries no Fargate size table, so the identical pair must register revision 1; got "
        f"{ec2_td['cpu']!r}/{ec2_td['memory']!r} rev {ec2_td['revision']!r}")

    fargate_td = ecs.describe_task_definition(taskDefinition=fargate_arn)["taskDefinition"]
    assert (fargate_td["cpu"], fargate_td["memory"], fargate_td["revision"]) == ("2048", "4096", 2), (
        "the valid Fargate pair registers behind the EC2 revision; got "
        f"{fargate_td['cpu']!r}/{fargate_td['memory']!r} rev {fargate_td['revision']!r}")


# ===== helpers =====
def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _deregister_family(ctx, family: str):
    """Deregister then delete every ACTIVE revision of `family`; a failed delete raises."""
    def _go() -> None:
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
