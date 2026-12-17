"""describe-services-primary-task-set-matches-describe-task-sets."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-services-primary-task-set-matches-describe-task-sets"
GROUP = "task-sets"
SERVICES = ["ecs"]

# AWS-published base image pinned by digest; the service keeps a desired count of 0, so no task pulls it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"key": "sim2real", "value": CHECK}]


def _ignore_missing(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _retire_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until DescribeServices reports it INACTIVE."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _service_task_sets(ecs, cluster: str, service: str) -> dict:
    found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert len(found) == 1, f"DescribeServices returned {len(found)} services for one name"
    return {ts["id"]: ts for ts in found[0].get("taskSets", [])}


def _without_service_arn(view: dict) -> dict:
    return {i: {k: v for k, v in ts.items() if k != "serviceArn"} for i, ts in view.items()}


def _settled_views(ecs, cluster: str, service: str, ids: list, budget_s: float):
    """Poll both reads until they agree on every task-set field but the service ARN's form."""
    stop = time.monotonic() + budget_s
    while True:
        from_service = _service_task_sets(ecs, cluster, service)
        direct = {
            ts["id"]: ts
            for ts in ecs.describe_task_sets(cluster=cluster, service=service, taskSets=ids)["taskSets"]
        }
        steady = all(ts.get("stabilityStatus") == "STEADY_STATE" for ts in direct.values())
        if steady and _without_service_arn(from_service) == _without_service_arn(direct) and sorted(direct) == sorted(ids):
            return from_service, direct
        if time.monotonic() > stop:
            raise AssertionError(
                "DescribeServices and DescribeTaskSets never agreed on the task sets: "
                f"service view {from_service!r}, task-set view {direct!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeServices lists an EXTERNAL service's primary task set with every field DescribeTaskSets
    reports for it and the same values, except that it names the service by its cluster-qualified ARN
    where DescribeTaskSets uses the ARN without the cluster."""
    ecs = ctx.client("ecs")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])
    group = net.security_group_id

    family = ctx.unique_name("sim2real-tsview-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["true"]}],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]))
    ctx.on_cleanup(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a))

    cluster = ctx.unique_name("sim2real-tsview-cl-")
    cluster_arn = ecs.create_cluster(clusterName=cluster, tags=_TAG)["cluster"]["clusterArn"]
    ctx.on_cleanup(_ignore_missing(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    service = ctx.unique_name("sim2real-tsview-svc-")
    service_arn = ecs.create_service(
        cluster=cluster,
        serviceName=service,
        desiredCount=0,
        deploymentController={"type": "EXTERNAL"},
        tags=_TAG,
    )["service"]["serviceArn"]
    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, service))

    network = {"awsvpcConfiguration": {"subnets": subnets, "securityGroups": [group], "assignPublicIp": "DISABLED"}}
    made = {}
    for label, pct in (("blue", 100.0), ("green", 25.0)):
        external = f"{label}-{family[-8:]}"
        ts = ecs.create_task_set(
            cluster=cluster,
            service=service,
            taskDefinition=td_arn,
            externalId=external,
            launchType="FARGATE",
            networkConfiguration=network,
            scale={"value": pct, "unit": "PERCENT"},
            tags=_TAG,
        )["taskSet"]
        ctx.on_cleanup(
            _ignore_missing(
                lambda i=ts["id"]: ecs.delete_task_set(cluster=cluster, service=service, taskSet=i, force=True),
                "TaskSetNotFoundException",
                "ServiceNotFoundException",
            )
        )
        made[label] = (ts["id"], external, pct)

    blue_id, blue_external, _ = made["blue"]
    green_id = made["green"][0]
    ecs.update_service_primary_task_set(cluster=cluster, service=service, primaryTaskSet=blue_id)

    left = ctx.time_left()
    from_service, direct = _settled_views(
        ecs, cluster, service, [blue_id, green_id], 240.0 if left is None else max(30.0, min(240.0, left - 60.0))
    )

    statuses = {i: from_service[i]["status"] for i in (blue_id, green_id)}
    assert statuses == {blue_id: "PRIMARY", green_id: "ACTIVE"}, (
        f"DescribeServices reports task-set statuses {sorted(statuses.values())!r}, expected PRIMARY and ACTIVE"
    )
    primary = from_service[blue_id]
    assert sorted(primary) == sorted(direct[blue_id]), (
        f"DescribeServices' primary task set carries fields {sorted(primary)!r}, "
        f"DescribeTaskSets carries {sorted(direct[blue_id])!r}"
    )
    seen = (
        primary["taskDefinition"],
        primary["externalId"],
        primary["launchType"],
        primary["scale"],
        primary["computedDesiredCount"],
        primary["serviceArn"],
        primary["clusterArn"],
    )
    want = (td_arn, blue_external, "FARGATE", {"value": 100.0, "unit": "PERCENT"}, 0, service_arn, cluster_arn)
    assert seen == want, f"the primary task set reads {seen!r}, expected {want!r}"
    short_arn = service_arn.split(":service/")[0] + f":service/{service}"
    arns = (primary["serviceArn"], direct[blue_id]["serviceArn"])
    assert arns == (service_arn, short_arn), (
        f"the service ARN forms read {arns!r}, expected the cluster-qualified form from DescribeServices "
        "and the form without the cluster from DescribeTaskSets"
    )
    vpc = primary["networkConfiguration"]["awsvpcConfiguration"]
    got_net = (sorted(vpc["subnets"]), vpc["securityGroups"], vpc["assignPublicIp"])
    assert got_net == (sorted(subnets), [group], "DISABLED"), (
        f"the primary task set's network reads {got_net!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
