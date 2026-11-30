"""ecsnrt-firelens-task-definition-round-trips-router-and-derived-attributes."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-firelens-task-definition-round-trips-router-and-derived-attributes"
GROUP = "task-definition"
SERVICES = ["ecs"]

#: The router's FireLens options, as its firelensConfiguration declares them.
ROUTER_OPTIONS = {"config-file-type": "file", "config-file-value": "/config/fluent-bit.conf",
                  "enable-ecs-log-metadata": "false"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FireLens task definition round-trips the router's firelensConfiguration, the bare awsfirelens
    driver (no options key) and the health check, and ECS derives what the caller never declared: the
    router runs as user "0" and requiresAttributes names the FireLens capabilities.
    """
    ecs = ctx.client("ecs")
    fam = ctx.unique_name("sim2real-ecsnrt-fl-")
    hc = {"command": ["CMD-SHELL", "pgrep -f fluent-bit || exit 1"], "interval": 30, "timeout": 5,
          "retries": 3, "startPeriod": 30}
    _register(
        ctx, family=fam, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[
            {"name": "router", "image": "example.invalid/sidecar:dev_build_sidecar_latest", "cpu": 512,
             "memoryReservation": 512, "essential": True, "healthCheck": hc,
             "firelensConfiguration": {"type": "fluentbit", "options": ROUTER_OPTIONS}},
            {"name": "app", "image": "example.invalid/service:dev_build_service_latest", "cpu": 2048,
             "memoryReservation": 1024, "essential": True, "logConfiguration": {"logDriver": "awsfirelens"}},
        ],
    )
    td = ecs.describe_task_definition(taskDefinition=fam)["taskDefinition"]
    by = {c["name"]: c for c in td["containerDefinitions"]}
    assert sorted(by) == ["app", "router"], f"the definition holds containers {sorted(by)!r}"

    router, app = by["router"], by["app"]
    fl = router.get("firelensConfiguration")
    assert fl == {"type": "fluentbit", "options": ROUTER_OPTIONS}, f"firelensConfiguration read back {fl!r}"
    assert router.get("healthCheck") == hc, f"the router's healthCheck read back {router.get('healthCheck')!r}"
    # Derived, not declared: ECS runs a FireLens router as root.
    assert router.get("user") == "0", f"the FireLens router's user is {router.get('user')!r}, expected '0'"
    assert "user" not in app, f"the app container gained a user {app.get('user')!r} it never declared"

    lc = app.get("logConfiguration")
    assert lc == {"logDriver": "awsfirelens"}, (
        f"the bare awsfirelens driver read back {lc!r}; an omitted options map must stay omitted"
    )
    attrs = {a["name"] for a in td.get("requiresAttributes") or []}
    want = {"ecs.capability.firelens.fluentbit", "ecs.capability.firelens.options.config.file",
            "com.amazonaws.ecs.capability.logging-driver.awsfirelens", "ecs.capability.container-health-check",
            "ecs.capability.task-eni"}
    assert want <= attrs, f"requiresAttributes is missing {sorted(want - attrs)!r}; got {sorted(attrs)!r}"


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
