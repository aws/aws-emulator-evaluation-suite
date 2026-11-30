"""list-services-launch-type-filter-isolates-external-services."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-services-launch-type-filter-isolates-external-services"
GROUP = "reference"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-list-external"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListServices with launchType EXTERNAL lists only the cluster's EXTERNAL service and EC2 only
    the EC2 one, each service reads back its launch type, and a deleted EXTERNAL service leaves
    the EXTERNAL listing empty while EC2 is unchanged.
    """
    ecs = ctx.client("ecs")
    cluster = ctx.unique_name("sim2real-ecsext-")
    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(_retrying(lambda: ecs.delete_cluster(cluster=cluster),
                             retry=("ClusterContainsServicesException",),
                             not_found=("ClusterNotFoundException",)))
    ec2_svc = _service(ctx, ecs, cluster, f"{cluster}-ec2", _definition(ctx, ecs, f"{cluster}-ec2",
                                                                         "EC2"), "EC2")
    ext_svc = _service(ctx, ecs, cluster, f"{cluster}-ext", _definition(ctx, ecs, f"{cluster}-ext",
                                                                         "EXTERNAL"), "EXTERNAL")

    described = {s["serviceArn"]: s["launchType"] for s in ecs.describe_services(
        cluster=cluster, services=[ec2_svc, ext_svc])["services"]}
    assert described == {ec2_svc: "EC2", ext_svc: "EXTERNAL"}, (
        f"each service must read back its launch type, got {described!r}")

    def listed(**kw) -> list[str]:
        return sorted(ecs.list_services(cluster=cluster, **kw)["serviceArns"])

    assert listed() == sorted([ec2_svc, ext_svc]), f"unfiltered listing: {listed()!r}"
    assert listed(launchType="EXTERNAL") == [ext_svc], (
        f"EXTERNAL must list only the external service, got {listed(launchType='EXTERNAL')!r}")
    assert listed(launchType="EC2") == [ec2_svc], (
        f"EC2 must list only the EC2 service, got {listed(launchType='EC2')!r}")
    assert listed(launchType="FARGATE") == [], (
        f"no Fargate service exists, got {listed(launchType='FARGATE')!r}")

    ecs.delete_service(cluster=cluster, service=ext_svc, force=True)
    _poll(lambda: listed(launchType="EXTERNAL"), lambda arns: arns == [],
          "the deleted external service leaving the EXTERNAL listing")
    assert listed(launchType="EC2") == [ec2_svc], (
        f"deleting the external service must not touch EC2, got {listed(launchType='EC2')!r}")


def _poll(probe, predicate, description: str, *, timeout_s=300.0, interval_s=5.0):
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
    """A cleanup running undo(), retrying while a dependent drains; any other failure raises."""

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


def _definition(ctx, ecs, family: str, compatibility: str) -> str:
    """A bridge definition for one launch type; the cluster has no instances, so nothing starts."""
    arn = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=[compatibility],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128, "essential": True}],
        tags=_TAGS)["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


def _service(ctx, ecs, cluster: str, name: str, td: str, launch_type: str) -> str:
    """A desired-0 service; cleanup force-deletes it (a repeat delete of INACTIVE is accepted)."""
    arn = ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td, desiredCount=0,
                             launchType=launch_type, tags=_TAGS)["service"]["serviceArn"]
    ctx.on_cleanup(_retrying(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
                             not_found=("ServiceNotFoundException",)))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
