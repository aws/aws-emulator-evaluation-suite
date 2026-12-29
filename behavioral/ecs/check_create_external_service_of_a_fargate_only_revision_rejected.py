"""create-external-service-of-a-fargate-only-revision-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-external-service-of-a-fargate-only-revision-rejected"
GROUP = "launch-compatibility"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _services(ecs, cluster: str, name: str) -> dict:
    """DescribeServices for ``name``, reduced to its statuses and failure reasons."""
    out = ecs.describe_services(cluster=cluster, services=[name])
    return {
        "statuses": [s["status"] for s in out["services"]],
        "failures": [f.get("reason") for f in out["failures"]],
    }


def _delete_if_present(ctx, ecs, cluster: str, name: str) -> None:
    """Force-delete service ``name`` if it exists and wait until it reads INACTIVE."""
    if not any(s == "ACTIVE" or s == "DRAINING" for s in _services(ecs, cluster, name)["statuses"]):
        return
    ecs.delete_service(cluster=cluster, service=name, force=True)
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 30.0)))
    while True:
        statuses = _services(ecs, cluster, name)["statuses"]
        if all(s == "INACTIVE" for s in statuses):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service {name} still reads {statuses!r} after its delete")
        time.sleep(2.0)


def _delete_cluster(ecs, cluster: str) -> None:
    """Delete the cluster, backing off while a deleted service still holds it."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "ClusterContainsServicesException" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _revision_arn(ctx, family: str, arn: str) -> str:
    """``arn`` once it reads as a revision ARN of ``family`` in this Region and account."""
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/"
        rf"{re.escape(family)}:[1-9][0-9]*",
        arn,
    ), f"unexpected task definition ARN for {family}: {arn!r}"
    return arn


def _drop_revision(ecs, arn: str) -> None:
    """Deregister then delete one revision."""
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService with launch type EXTERNAL refuses a FARGATE-only awsvpc revision with
    InvalidParameterException naming launch_type EXTERNAL and creates no service; the same
    request naming an EXTERNAL bridge revision then creates the service under that name.
    """
    ecs = ctx.client("ecs")
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-cs-ext-")
    ecs.create_cluster(clusterName=cluster, tags=ecs_tags)
    ctx.on_cleanup(lambda c=cluster: _delete_cluster(ecs, c))

    fargate_family = ctx.unique_name("sim2real-cs-fgonly-")
    fargate_only = ecs.register_task_definition(
        family=fargate_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "app", "image": _IMAGE, "essential": True, "command": ["echo", "fg"]}
        ],
        tags=ecs_tags,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=fargate_only: _drop_revision(ecs, a))
    _revision_arn(ctx, fargate_family, fargate_only)
    external_family = ctx.unique_name("sim2real-cs-extrev-")
    external = ecs.register_task_definition(
        family=external_family,
        networkMode="bridge",
        requiresCompatibilities=["EXTERNAL"],
        containerDefinitions=[
            {
                "name": "app",
                "image": _IMAGE,
                "essential": True,
                "memory": 64,
                "command": ["echo", "ext"],
            }
        ],
        tags=ecs_tags,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=external: _drop_revision(ecs, a))
    _revision_arn(ctx, external_family, external)
    assert fargate_only != external, f"both revisions read the same ARN {external!r}"

    name = ctx.unique_name("sim2real-cs-svc-")
    # Deletes the service if either create below is accepted.
    ctx.on_cleanup(lambda n=name: _delete_if_present(ctx, ecs, cluster, n))

    def create(revision: str):
        return ecs.create_service(
            cluster=cluster,
            serviceName=name,
            taskDefinition=revision,
            desiredCount=0,
            launchType="EXTERNAL",
            tags=ecs_tags,
        )

    got = _refusal(lambda: create(fargate_only))
    assert got == (
        "InvalidParameterException",
        "Task definition does not support launch_type EXTERNAL.",
    ), f"CreateService EXTERNAL of a FARGATE-only revision answered {got!r}"

    absent = _services(ecs, cluster, name)
    assert absent == {"statuses": [], "failures": ["MISSING"]}, (
        f"after the refused create DescribeServices reads {absent!r}"
    )

    service = create(external)["service"]
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:service/"
        rf"{re.escape(cluster)}/{re.escape(name)}",
        service["serviceArn"],
    ), f"unexpected service ARN: {service['serviceArn']!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        read = ecs.describe_services(cluster=cluster, services=[name])["services"]
        seen = [(s["status"], s["launchType"], s["taskDefinition"]) for s in read]
        if seen == [("ACTIVE", "EXTERNAL", external)] or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert seen == [("ACTIVE", "EXTERNAL", external)], (
        f"the accepted create reads back {seen!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
