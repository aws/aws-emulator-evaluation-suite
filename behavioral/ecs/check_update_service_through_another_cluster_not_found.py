"""update-service-through-another-cluster-not-found."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-service-through-another-cluster-not-found"
GROUP = "service-config"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-svc-wrong-cluster"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateService and DeleteService naming a real service through a cluster that does not hold
    it are refused with ServiceNotFoundException and change nothing; the identical update through
    the service's own cluster is applied.
    """
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-ecswc-")
    home, other = f"{tok}-a", f"{tok}-b"
    for cluster in (home, other):
        _cluster(ctx, ecs, cluster)
    td = _bridge_definition(ctx, ecs, tok)
    name = f"{tok}-svc"
    ecs.create_service(cluster=home, serviceName=name, taskDefinition=td, desiredCount=0,
                       launchType="EC2", tags=_TAGS,
                       deploymentConfiguration={"maximumPercent": 200, "minimumHealthyPercent": 100})
    ctx.on_cleanup(_retrying(lambda: ecs.delete_service(cluster=home, service=name, force=True),
                             not_found=("ServiceNotFoundException",)))
    change = {"maximumPercent": 150, "minimumHealthyPercent": 50}

    def config() -> tuple:
        dc = ecs.describe_services(cluster=home, services=[name])["services"][0][
            "deploymentConfiguration"]
        return dc["maximumPercent"], dc["minimumHealthyPercent"]

    got = _error(lambda: ecs.update_service(cluster=other, service=name,
                                            deploymentConfiguration=change))
    assert got == ("ServiceNotFoundException", "Service not found."), (
        f"UpdateService through the other cluster: {got!r}")
    got = _error(lambda: ecs.delete_service(cluster=other, service=name, force=True))
    assert got == ("ServiceNotFoundException", ""), (
        f"DeleteService through the other cluster: {got!r}")
    assert config() == (200, 100), f"the refused update changed the service to {config()!r}"
    status = ecs.describe_services(cluster=home, services=[name])["services"][0]["status"]
    assert status == "ACTIVE", f"the refused delete moved the service to {status!r}"
    assert ecs.list_services(cluster=other)["serviceArns"] == [], "the other cluster gained a service"

    ecs.update_service(cluster=home, service=name, deploymentConfiguration=change)
    assert config() == (150, 50), f"the update through the home cluster read back {config()!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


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


def _cluster(ctx, ecs, name: str) -> None:
    ecs.create_cluster(clusterName=name, tags=_TAGS)
    ctx.on_cleanup(_retrying(lambda: ecs.delete_cluster(cluster=name),
                             retry=("ClusterContainsServicesException",),
                             not_found=("ClusterNotFoundException",)))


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
