"""describe-services-resolves-a-name-only-within-its-cluster."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-services-resolves-a-name-only-within-its-cluster"
GROUP = "service-health"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-svc-scope"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeServices resolves a service name only inside the cluster it names: through another
    cluster the name is a per-item MISSING failure carrying that cluster's ARN and the real ARN
    is refused, while the home cluster describes it by name and by ARN alike.
    """
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-ecsscope-")
    home, other = f"{tok}-a", f"{tok}-b"
    for cluster in (home, other):
        _cluster(ctx, ecs, cluster)
    td = _bridge_definition(ctx, ecs, tok)
    name = f"{tok}-svc"
    arn_home = _service(ctx, ecs, home, name, td)["serviceArn"]
    assert arn_home == f"arn:aws:ecs:{ctx.region}:{ctx.account}:service/{home}/{name}", (
        f"the service ARN must carry its cluster, got {arn_home!r}")

    r = ecs.describe_services(cluster=other, services=[name])
    assert r["services"] == [], f"{other!r} holds no {name!r}, described {r['services']!r}"
    fails = [(f["arn"], f["reason"]) for f in r["failures"]]
    expected = [(f"arn:aws:ecs:{ctx.region}:{ctx.account}:service/{other}/{name}", "MISSING")]
    assert fails == expected, f"failures in the other cluster: {fails!r}, expected {expected!r}"
    got = _error(lambda: ecs.describe_services(cluster=other, services=[arn_home]))
    refusal = ("InvalidParameterException", "Service is not within the provided Cluster.")
    assert got == refusal, f"the home ARN through the other cluster: {got!r}, expected {refusal!r}"

    for ref in (name, arn_home):
        r = ecs.describe_services(cluster=home, services=[ref])
        found = [(x["serviceArn"], x["status"]) for x in r["services"]]
        assert (found, r["failures"]) == ([(arn_home, "ACTIVE")], []), (
            f"the home cluster must describe {ref!r} as the ACTIVE service, got {r!r}")
    assert ecs.list_services(cluster=other)["serviceArns"] == [], "the other cluster lists a service"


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


def _service(ctx, ecs, cluster: str, name: str, td: str) -> dict:
    """A desired-0 EC2 service; cleanup force-deletes it (a repeat delete of INACTIVE is accepted)."""
    svc = ecs.create_service(cluster=cluster, serviceName=name, taskDefinition=td, desiredCount=0,
                             launchType="EC2", tags=_TAGS)["service"]
    ctx.on_cleanup(_retrying(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
                             not_found=("ServiceNotFoundException", "ClusterNotFoundException")))
    return svc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
