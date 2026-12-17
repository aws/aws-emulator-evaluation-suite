"""service-arn-path-carries-its-cluster-and-service-name."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-arn-path-carries-its-cluster-and-service-name"
GROUP = "identifiers"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_service(ecs, cluster: str, name: str) -> None:
    """Force-delete the service and wait until DescribeServices reports it INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        got = ecs.describe_services(cluster=cluster, services=[name])["services"]
        if not got or got[0]["status"] == "INACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"service {name!r} did not reach INACTIVE within 240 s")


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service ARN's resource path is service/<clusterName>/<serviceName>, so one service name
    in two clusters yields two ARNs, each resolvable only in its own cluster.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-account-settings.html#ecs-resource-ids
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateService.html
    """
    ecs = ctx.client("ecs")
    tag = [{"key": "sim2real", "value": CHECK}]
    home = ctx.unique_name("sim2real-arnpath-a-")
    other = ctx.unique_name("sim2real-arnpath-b-")
    svc = ctx.unique_name("sim2real-arnpath-svc-")
    prefix = f"arn:aws:ecs:{ctx.region}:{ctx.account}"

    clusters = {}
    for name in (home, other):
        made = ecs.create_cluster(clusterName=name, tags=tag)["cluster"]
        ctx.on_cleanup(
            _teardown(lambda n=name: ecs.delete_cluster(cluster=n), "ClusterNotFoundException")
        )
        clusters[name] = made["clusterArn"]
        assert made["clusterArn"] == f"{prefix}:cluster/{name}", (
            f"cluster ARN was {made['clusterArn']!r}, expected the cluster/<name> form"
        )

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-arnpath-td-"),
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[
            {"name": "app", "image": _IMAGE, "memory": 64, "essential": True,
             "command": ["sleep", "60"]}
        ],
        tags=tag,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td: _drop_task_definition(ecs, a))

    arns = {}
    for name in (home, other):
        made = ecs.create_service(
            cluster=name, serviceName=svc, taskDefinition=td, desiredCount=0,
            launchType="EC2", tags=tag,
        )["service"]
        ctx.on_cleanup(lambda n=name: _drop_service(ecs, n, svc))
        arns[name] = made["serviceArn"]
        want = f"{prefix}:service/{name}/{svc}"
        assert made["serviceArn"] == want, (
            f"CreateService in cluster {name!r} returned serviceArn {made['serviceArn']!r}, "
            f"expected {want!r}"
        )
        assert made["clusterArn"] == clusters[name], (
            f"service clusterArn {made['clusterArn']!r} is not its cluster's {clusters[name]!r}"
        )

    assert arns[home] != arns[other], f"one service name in two clusters gave one ARN {arns[home]!r}"

    for name in (home, other):
        listed = [
            a for page in ecs.get_paginator("list_services").paginate(cluster=name)
            for a in page["serviceArns"]
        ]
        assert listed == [arns[name]], (
            f"ListServices for cluster {name!r} gave {listed!r}, expected only {arns[name]!r}"
        )
        by_arn = ecs.describe_services(cluster=name, services=[arns[name]])
        assert by_arn["failures"] == [], f"describe by ARN in its own cluster failed: {by_arn['failures']!r}"
        got = by_arn["services"][0]
        assert (got["serviceArn"], got["serviceName"], got["clusterArn"]) == (
            arns[name], svc, clusters[name]
        ), f"describe by ARN in cluster {name!r} returned {got['serviceArn']!r}/{got['clusterArn']!r}"

    for name, elsewhere in ((home, other), (other, home)):
        try:
            crossed = ecs.describe_services(cluster=elsewhere, services=[arns[name]])
        except ClientError as exc:
            err = exc.response["Error"]
            got_err = (err["Code"], err.get("Message", ""))
        else:
            raise AssertionError(
                f"cluster {elsewhere!r} accepted the ARN of cluster {name!r}'s service: {crossed!r}"
            )
        assert got_err == ("InvalidParameterException", "Service is not within the provided Cluster."), (
            f"describe in cluster {elsewhere!r} by the other cluster's service ARN gave {got_err!r}"
        )

    ecs.delete_service(cluster=other, service=svc, force=True)
    deadline = time.monotonic() + 240
    while True:
        gone = ecs.describe_services(cluster=other, services=[svc])["services"]
        if gone and gone[0]["status"] == "INACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted service never reached INACTIVE: {gone!r}")
        time.sleep(2)

    survivor = ecs.describe_services(cluster=home, services=[svc])
    assert survivor["failures"] == [], f"deleting the other cluster's service touched this one: {survivor!r}"
    assert (survivor["services"][0]["serviceArn"], survivor["services"][0]["status"]) == (
        arns[home], "ACTIVE"
    ), f"same-named service in cluster {home!r} is {survivor['services'][0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
