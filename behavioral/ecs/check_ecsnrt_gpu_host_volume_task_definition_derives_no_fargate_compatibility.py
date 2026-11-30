"""ecsnrt-gpu-host-volume-task-definition-derives-no-fargate-compatibility."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-gpu-host-volume-task-definition-derives-no-fargate-compatibility"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GPU + host-path-volume task definition round-trips both, omits the cpu/memory it never set,
    and is derived EC2-compatible but not FARGATE-compatible; a control without them is
    FARGATE-compatible, so the two derived compatibility sets differ by exactly FARGATE.
    """
    ecs = ctx.client("ecs")
    gpu_fam = ctx.unique_name("sim2real-ecsnrt-gpu-")
    _register(
        ctx, family=gpu_fam, networkMode="awsvpc",
        volumes=[{"name": "models-volume", "host": {"sourcePath": "/opt/models"}}],
        containerDefinitions=[{
            "name": "app", "image": "example.invalid/service:dev_build_service_latest", "cpu": 2048,
            "memoryReservation": 16000, "essential": True,
            "portMappings": [{"containerPort": 8080, "hostPort": 8080, "protocol": "tcp"}],
            "resourceRequirements": [{"type": "GPU", "value": "1"}],
            "mountPoints": [{"sourceVolume": "models-volume", "containerPath": "/mnt/models", "readOnly": False}],
        }],
    )
    ctl_fam = ctx.unique_name("sim2real-ecsnrt-ctl-")
    _register(
        ctx, family=ctl_fam, networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main",
                               "essential": True,
                               "portMappings": [{"containerPort": 8080, "protocol": "tcp"}]}],
    )

    gpu = ecs.describe_task_definition(taskDefinition=gpu_fam)["taskDefinition"]
    ctl = ecs.describe_task_definition(taskDefinition=ctl_fam)["taskDefinition"]

    c = gpu["containerDefinitions"]
    assert len(c) == 1, f"expected one container, got {len(c)}"
    rr = c[0].get("resourceRequirements")
    assert rr == [{"value": "1", "type": "GPU"}], f"resourceRequirements read back {rr!r}"
    assert gpu.get("volumes") == [{"name": "models-volume", "host": {"sourcePath": "/opt/models"}}], (
        f"volumes read back {gpu.get('volumes')!r}"
    )
    mp = c[0].get("mountPoints")
    assert mp == [{"sourceVolume": "models-volume", "containerPath": "/mnt/models", "readOnly": False}], (
        f"mountPoints read back {mp!r}"
    )
    omitted = sorted(k for k in ("cpu", "memory", "requiresCompatibilities") if k in gpu)
    assert omitted == [], f"task-level keys the caller omitted came back: {omitted!r} -> {[gpu[k] for k in omitted]!r}"

    gc, cc = set(gpu.get("compatibilities") or []), set(ctl.get("compatibilities") or [])
    assert "EC2" in gc and "FARGATE" not in gc, (
        f"a GPU + host-volume definition derived compatibilities {sorted(gc)!r}: EC2 must be in, FARGATE out"
    )
    assert "FARGATE" in cc, f"the control without GPU/host volume derived {sorted(cc)!r}, which must include FARGATE"
    # The differential: the two definitions differ ONLY in the Fargate-incompatible features, so the
    # derived sets must differ by exactly FARGATE.
    assert cc - gc == {"FARGATE"} and gc <= cc, (
        f"compatibilities differ by {sorted(cc ^ gc)!r}; the GPU/host-volume features remove FARGATE alone"
    )


# ===== helpers =====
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; a SUCCESS is itself the finding, so it fails loudly."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


#: Every ECS resource is tagged at create, so a tag search finds any remainder.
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
