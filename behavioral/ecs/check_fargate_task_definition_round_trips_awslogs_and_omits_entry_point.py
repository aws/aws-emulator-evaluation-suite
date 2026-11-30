"""fargate-task-definition-round-trips-awslogs-and-omits-entry-point."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "fargate-task-definition-round-trips-awslogs-and-omits-entry-point"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Fargate task definition reads back its awslogs options and environment, and no entryPoint.

    cpu/memory come back as the strings "256"/"512", `compatibilities` includes FARGATE, the awslogs
    options and environment pairs survive (as a set), and an undeclared entryPoint stays absent."""
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-flint-motion-")
    group = ctx.unique_name("sim2real-flint-logs-")
    env = [{"name": "CLUSTER_NAME", "value": "Basalt"}, {"name": "STAGE", "value": "prod"},
           {"name": "QUARTZ_LATENCY_MODE_PARAM", "value": f"/{family}/quartz-latency-mode"}]
    log = {"logDriver": "awslogs", "options": {
        "awslogs-group": group, "awslogs-region": ctx.region,
        "awslogs-stream-prefix": "HLSProcess/container"}}
    exec_role = _execution_role(ctx, family)
    ctx.on_cleanup(_deregister_family(ctx, family))
    td = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
        memory="512", executionRoleArn=exec_role, tags=[{"key": "sim2real", "value": "flint"}],
        containerDefinitions=[dict(_container(), environment=env,
                                   logConfiguration=log)])["taskDefinition"]

    got = ecs.describe_task_definition(taskDefinition=td["taskDefinitionArn"])["taskDefinition"]
    assert (got["family"], got["revision"], got["status"]) == (family, 1, "ACTIVE"), (
        f"family/revision/status read back {(got['family'], got['revision'], got['status'])!r}"
    )
    assert (got["cpu"], got["memory"], got["networkMode"]) == ("256", "512", "awsvpc"), (
        f"cpu/memory/networkMode read back {(got.get('cpu'), got.get('memory'), got.get('networkMode'))!r}"
    )
    assert got["requiresCompatibilities"] == ["FARGATE"], (
        f"requiresCompatibilities read back {got.get('requiresCompatibilities')!r}"
    )
    assert "FARGATE" in got["compatibilities"], (
        f"the derived compatibilities {got.get('compatibilities')!r} should include FARGATE"
    )
    containers = got["containerDefinitions"]
    assert len(containers) == 1, f"one container was declared, got {len(containers)}"
    c = containers[0]
    # ORDER is not part of the contract: measured, ECS serves the three pairs in a different order
    # than they were declared. The pairs themselves must all survive, and nothing may be added.
    got_env = sorted((e["name"], e["value"]) for e in c["environment"])
    assert got_env == sorted((e["name"], e["value"]) for e in env), (
        f"environment read back {c.get('environment')!r}, declared {env!r}"
    )
    assert c["logConfiguration"] == log, (
        f"logConfiguration read back {c.get('logConfiguration')!r}, declared {log!r}"
    )
    assert "entryPoint" not in c and "command" not in c, (
        f"entryPoint/command were never declared, read back "
        f"{ {k: c[k] for k in ('entryPoint', 'command') if k in c}!r}"
    )
    assert got.get("executionRoleArn") == exec_role, (
        f"executionRoleArn read back {got.get('executionRoleArn')!r}, declared {exec_role!r}"
    )
    assert "taskRoleArn" not in got, (
        f"no task role was declared, read back {got.get('taskRoleArn')!r}"
    )


# ===== helpers =====
def _execution_role(ctx, tok: str) -> str:
    """A task execution role (ecs-tasks trust); nothing assumes it, it is only referenced."""
    import json

    iam = ctx.client("iam")
    name = f"{tok}-exec"[:64]
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Description="sim2real ecs execution role",
                          Tags=[{"Key": "sim2real", "Value": "flint"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=name))
    return arn


_IMAGE = "public.ecr.aws/aws-cli/aws-cli:latest"


def _error_code(fn) -> str:
    """The AWS error code fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _container(name: str = "HLSProcess") -> dict:
    return {"name": name, "image": _IMAGE, "essential": True, "cpu": 256, "memory": 512}


def _deregister_family(ctx, family: str):
    """Deregister then delete every revision of `family`; a failure raises."""
    def _go():
        ecs = ctx.client("ecs")
        try:
            arns, active = [], []
            for status in ("ACTIVE", "INACTIVE"):
                for page in ecs.get_paginator("list_task_definitions").paginate(
                        familyPrefix=family, status=status):
                    arns.extend(page.get("taskDefinitionArns", []))
                    if status == "ACTIVE":
                        active.extend(page.get("taskDefinitionArns", []))
            for arn in active:
                ecs.deregister_task_definition(taskDefinition=arn)
            for i in range(0, len(arns), 10):
                ecs.delete_task_definitions(taskDefinitions=arns[i : i + 10])
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"task definition family {family}: {exc}") from exc
    return _go


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
