"""ecsnrt-fargate-definition-with-gpu-or-host-path-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-fargate-definition-with-gpu-or-host-path-rejected"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Requiring FARGATE compatibility for a definition that asks for a GPU, or that mounts a
    host-path volume, is refused with the specific ClientException message naming the feature;
    the identical definitions requiring EC2 register.
    """
    ecs = ctx.client("ecs")
    gpu_c = [{"name": "app", "image": "example.invalid/service:dev_build_service_latest", "essential": True,
              "resourceRequirements": [{"type": "GPU", "value": "1"}]}]
    vol_c = [{"name": "app", "image": "example.invalid/service:dev_build_service_latest", "essential": True,
              "mountPoints": [{"sourceVolume": "models", "containerPath": "/mnt/models"}]}]
    vols = [{"name": "models", "host": {"sourcePath": "/opt/models"}}]
    base = {"networkMode": "awsvpc", "cpu": "1024", "memory": "4096"}

    gpu_fam, vol_fam = ctx.unique_name("sim2real-ecsnrt-fgpu-"), ctx.unique_name("sim2real-ecsnrt-fvol-")
    got = _error(lambda: ecs.register_task_definition(
        family=gpu_fam, requiresCompatibilities=["FARGATE"], containerDefinitions=gpu_c, **base))
    expected = ("ClientException", "Tasks using the Fargate launch type do not support GPU resource requirements.")
    assert got == expected, f"a FARGATE GPU definition returned {got!r}, expected {expected!r}"
    got = _error(lambda: ecs.register_task_definition(
        family=vol_fam, requiresCompatibilities=["FARGATE"], containerDefinitions=vol_c, volumes=vols, **base))
    expected = ("ClientException", "Fargate compatible task definitions do not support sourcePath")
    assert got == expected, f"a FARGATE host-path definition returned {got!r}, expected {expected!r}"
    for fam in (gpu_fam, vol_fam):
        left = ecs.list_task_definitions(familyPrefix=fam)["taskDefinitionArns"]
        assert left == [], f"the refused {fam!r} still left revisions: {left!r}"

    # Positive control: the same containers, requiring EC2, register.
    gpu = _register(ctx, family=gpu_fam, requiresCompatibilities=["EC2"], containerDefinitions=gpu_c, **base)
    vol = _register(ctx, family=vol_fam, requiresCompatibilities=["EC2"], containerDefinitions=vol_c,
                    volumes=vols, **base)
    got = (gpu["revision"], gpu["requiresCompatibilities"], vol["revision"], vol["requiresCompatibilities"])
    assert got == (1, ["EC2"], 1, ["EC2"]), f"the EC2 controls registered as {got!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


#: Every ECS resource is tagged at create.
_ECS_TAGS = [{"key": "sim2real", "value": "ecsnrt"}]


def _cluster(ctx, prefix: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=_ECS_TAGS)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait until ECS reports the service INACTIVE (the cluster
    delete registered before it fails while a service is still DRAINING)."""
    ecs = ctx.client("ecs")
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
