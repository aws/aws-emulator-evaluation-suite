"""deleted-cluster-name-recreates-an-empty-active-cluster."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-cluster-name-recreates-an-empty-active-cluster"
GROUP = "cluster"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-cluster-recreate"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted cluster refuses a new service, and CreateCluster under its name brings back an
    ACTIVE cluster at the same ARN that holds none of the old services and accepts a new one.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecsrecl-")
    arn = ecs.create_cluster(clusterName=name, tags=_TAGS)["cluster"]["clusterArn"]
    ctx.on_cleanup(_retrying(lambda: ecs.delete_cluster(cluster=name),
                             retry=("ClusterContainsServicesException",),
                             not_found=("ClusterNotFoundException",)))
    td = _bridge_definition(ctx, ecs, name)
    svc = f"{name}-svc"

    def create_service():
        return ecs.create_service(cluster=name, serviceName=svc, taskDefinition=td,
                                  desiredCount=0, launchType="EC2", tags=_TAGS)["service"]

    ctx.on_cleanup(_retrying(lambda: ecs.delete_service(cluster=name, service=svc, force=True),
                             not_found=("ServiceNotFoundException", "ClusterNotFoundException")))
    old = create_service()["serviceArn"]
    ecs.delete_service(cluster=name, service=svc, force=True)
    _poll(lambda: ecs.describe_services(cluster=name, services=[svc])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", "the old service INACTIVE")
    _retrying(lambda: ecs.delete_cluster(cluster=name),
              retry=("ClusterContainsServicesException",))()
    seen = ecs.describe_clusters(clusters=[name])
    status = seen["clusters"][0]["status"] if seen["clusters"] else "MISSING"
    assert status in ("INACTIVE", "MISSING"), f"the deleted cluster reads {status!r}"

    got = _error(create_service)
    expected = ("ClusterNotFoundException",
                "The referenced cluster was inactive." if status == "INACTIVE" else "Cluster not found.")
    assert got == expected, f"CreateService on the deleted ({status}) cluster: {got!r}, expected {expected!r}"

    again = ecs.create_cluster(clusterName=name, tags=_TAGS)["cluster"]
    assert (again["clusterArn"], again["status"]) == (arn, "ACTIVE"), (
        f"re-creating {name!r} must give the same ARN, ACTIVE; got "
        f"{(again['clusterArn'], again['status'])!r}")
    read = ecs.describe_clusters(clusters=[name])["clusters"][0]
    assert (read["status"], read["activeServicesCount"]) == ("ACTIVE", 0), (
        f"the re-created cluster reads {(read['status'], read['activeServicesCount'])!r}")
    assert ecs.list_services(cluster=name)["serviceArns"] == [], (
        "the re-created cluster must not list the deleted cluster's service")
    new = create_service()
    assert (new["serviceArn"], new["status"]) == (old, "ACTIVE"), (
        f"the old service name must be usable again, got {(new['serviceArn'], new['status'])!r}")
    confirmed = ecs.describe_services(cluster=name, services=[svc])["services"][0]
    assert (confirmed["serviceArn"], confirmed["status"]) == (old, "ACTIVE"), (
        f"an independent describe must agree the reused name is ACTIVE at {old!r}, got "
        f"{(confirmed['serviceArn'], confirmed['status'])!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _poll(probe, predicate, description: str, *, timeout_s=420.0, interval_s=10.0):
    """Poll probe() until predicate(result) holds; raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _retrying(undo, *, retry=(), not_found=(), timeout_s=420.0, interval_s=10.0):
    """Run undo(), retrying while a dependent drains; any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in retry or time.monotonic() >= deadline:
                    raise
            time.sleep(interval_s)

    return run_undo


def _bridge_definition(ctx, ecs, family: str) -> str:
    """An EC2 bridge definition: a desired-0 service on it needs no VPC and starts nothing."""
    arn = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128, "essential": True}],
        tags=_TAGS)["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
