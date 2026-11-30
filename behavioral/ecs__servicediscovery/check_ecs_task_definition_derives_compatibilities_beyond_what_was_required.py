"""ecs-task-definition-derives-compatibilities-beyond-what-was-required."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-task-definition-derives-compatibilities-beyond-what-was-required"
GROUP = "task-definitions"
SERVICES = ['ecs']


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _task_definition(ctx, memory: int = 128) -> tuple[str, str]:
    """A bridge/EC2 task definition running nginx from the public ECR mirror; (family, container).

    hostPort 0 asks ECS for an ephemeral host port at run time.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.27",
            "essential": True, "cpu": 128, "memory": memory,
            "portMappings": [{"containerPort": 80, "hostPort": 0, "protocol": "tcp"}],
        }],
    )
    ctx.on_cleanup(lambda: _drop_task_definitions(ctx, family))
    return family, container


def _drop_task_definitions(ctx, family: str) -> None:
    ecs = ctx.client("ecs")
    try:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
            for arn in page["taskDefinitionArns"]:
                ecs.deregister_task_definition(taskDefinition=arn)
                ecs.delete_task_definitions(taskDefinitions=[arn])
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not drop task definitions for {family}: {exc}") from exc


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bridge-mode task definition requiring [EC2] reports derived compatibilities [EXTERNAL, EC2]
    (never FARGATE, which bridge networking rules out), keeps hostPort 0, adds no entries to four
    undeclared container lists, and invents no logConfiguration.
    """
    ecs = ctx.client("ecs")
    family, container = _task_definition(ctx)

    td = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    assert td["requiresCompatibilities"] == ["EC2"], (
        f"requiresCompatibilities is {td.get('requiresCompatibilities')!r}, expected exactly what "
        f"was declared: ['EC2']"
    )
    assert sorted(td["compatibilities"]) == ["EC2", "EXTERNAL"], (
        f"compatibilities is {td.get('compatibilities')!r}; real AWS DERIVES [EXTERNAL, EC2] from "
        f"a bridge-mode definition, a superset of what was required"
    )
    assert "FARGATE" not in td["compatibilities"], (
        f"compatibilities includes FARGATE ({td['compatibilities']!r}); bridge networking is not "
        f"Fargate-compatible, so deriving it would be wrong"
    )
    assert td["networkMode"] == "bridge", (
        f"networkMode is {td.get('networkMode')!r}, expected bridge"
    )
    assert td["revision"] == 1 and td["status"] == "ACTIVE", (
        f"the first registration reports revision {td.get('revision')!r} status "
        f"{td.get('status')!r}, expected 1 / ACTIVE"
    )
    assert td["taskDefinitionArn"].endswith(f"{family}:1"), (
        f"taskDefinitionArn is {td['taskDefinitionArn']!r}, expected it to end with {family}:1"
    )

    definitions = td["containerDefinitions"]
    assert len(definitions) == 1, (
        f"containerDefinitions holds {len(definitions)} entries: "
        f"{[d.get('name') for d in definitions]!r}"
    )
    definition = definitions[0]
    assert definition["name"] == container, (
        f"the container is named {definition['name']!r}, expected {container!r}"
    )
    assert definition["portMappings"] == [
        {"containerPort": 80, "hostPort": 0, "protocol": "tcp"}], (
        f"portMappings is {definition['portMappings']!r}; hostPort 0 must survive as 0 — it is the "
        f"request for an ephemeral host port"
    )
    # The model allows an empty optional list to be omitted, so absent and [] both pass.
    for field in ("environment", "mountPoints", "volumesFrom", "systemControls"):
        assert definition.get(field, []) == [], (
            f"containerDefinitions[0].{field} is {definition.get(field)!r} on a definition that "
            f"declared none"
        )
    assert "logConfiguration" not in definition, (
        f"logConfiguration is {definition.get('logConfiguration')!r} on a definition that declared "
        f"none; an emulator that invents a default awslogs driver has changed where the logs go"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
