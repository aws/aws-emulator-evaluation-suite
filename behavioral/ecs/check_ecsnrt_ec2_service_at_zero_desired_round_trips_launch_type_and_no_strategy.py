"""ecsnrt-ec2-service-at-zero-desired-round-trips-launch-type-and-no-strategy."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-ec2-service-at-zero-desired-round-trips-launch-type-and-no-strategy"
GROUP = "service-config"
SERVICES = ["ecs"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EC2 service created at desiredCount=0 reads back counts 0, launchType EC2, no
    capacityProviderStrategy and the 0/100 deployment bounds, and the cluster has no tasks."""
    ecs = ctx.client("ecs")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    td = _register(
        ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), networkMode="bridge",
        requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_latest",
                               "memoryReservation": 64, "essential": True}],
    )
    svc = ctx.unique_name("sim2real-ecsnrt-svc-")
    created = ecs.create_service(
        cluster=cluster, serviceName=svc, taskDefinition=td["taskDefinitionArn"], desiredCount=0,
        launchType="EC2", deploymentConfiguration={"minimumHealthyPercent": 0, "maximumPercent": 100},
        tags=_ECS_TAGS,
    )["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, svc))
    assert created["serviceName"] == svc, f"CreateService echoed {created['serviceName']!r}, expected {svc!r}"

    got = ecs.describe_services(cluster=cluster, services=[svc])["services"]
    assert len(got) == 1, f"DescribeServices({svc!r}) returned {len(got)} services"
    s = got[0]
    counts = (s["desiredCount"], s["runningCount"], s["pendingCount"])
    assert counts == (0, 0, 0), f"(desired, running, pending) is {counts!r}, expected (0, 0, 0)"
    assert s["launchType"] == "EC2", f"launchType is {s.get('launchType')!r}, expected 'EC2'"
    assert not s.get("capacityProviderStrategy"), (
        f"the strategy was omitted but DescribeServices reports {s.get('capacityProviderStrategy')!r}"
    )
    dc = s["deploymentConfiguration"]
    bounds = (dc["minimumHealthyPercent"], dc["maximumPercent"])
    assert bounds == (0, 100), f"deployment bounds are {bounds!r}, expected the declared (0, 100)"
    assert s["taskDefinition"] == td["taskDefinitionArn"], (
        f"the service runs {s['taskDefinition']!r}, expected {td['taskDefinitionArn']!r}"
    )
    assert s["schedulingStrategy"] == "REPLICA", f"schedulingStrategy is {s.get('schedulingStrategy')!r}"

    primary = [d for d in s["deployments"] if d["status"] == "PRIMARY"]
    assert len(primary) == 1, f"expected one PRIMARY deployment, got {s['deployments']!r}"
    assert primary[0]["desiredCount"] == 0, f"the PRIMARY deployment wants {primary[0]['desiredCount']!r} tasks"
    assert primary[0]["launchType"] == "EC2", f"the PRIMARY deployment launchType is {primary[0].get('launchType')!r}"

    tasks = ecs.list_tasks(cluster=cluster)["taskArns"]
    assert tasks == [], f"a desiredCount=0 service left tasks in the cluster: {tasks!r}"
    c = ecs.describe_clusters(clusters=[cluster])["clusters"][0]
    tally = (c["activeServicesCount"], c["runningTasksCount"], c["pendingTasksCount"])
    assert tally == (1, 0, 0), f"cluster (services, running, pending) is {tally!r}, expected (1, 0, 0)"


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
