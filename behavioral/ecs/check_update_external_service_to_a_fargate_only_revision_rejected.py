"""update-external-service-to-a-fargate-only-revision-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-external-service-to-a-fargate-only-revision-rejected"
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


def _until(ctx, read, done, *, cap_s: float, what: str):
    """Read until ``done(value)`` holds, within ``cap_s`` trimmed to the time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _drop_revision(ecs, arn: str) -> None:
    """Deregister then delete one revision."""
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _remove_service(ctx, ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _until(
        ctx,
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda found: all(s["status"] == "INACTIVE" for s in found),
        cap_s=180,
        what=f"service {service} inactive",
    )


def _remove_cluster(ecs, cluster: str) -> None:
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


def _external_revision(ecs, family: str, marker: str) -> str:
    """A bridge revision of ``family`` that requires EXTERNAL; its ARN."""
    return ecs.register_task_definition(
        family=family,
        networkMode="bridge",
        requiresCompatibilities=["EXTERNAL"],
        containerDefinitions=[
            {
                "name": "worker",
                "image": _IMAGE,
                "essential": True,
                "memory": 64,
                "command": ["echo", marker],
            }
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateService checks the new revision against the service's launch type: an EXTERNAL
    service refuses a FARGATE-only awsvpc revision with InvalidParameterException naming
    launch_type EXTERNAL and keeps its revision, while another EXTERNAL revision is accepted.
    """
    ecs = ctx.client("ecs")
    ecs_tags = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-us-ext-")
    ecs.create_cluster(clusterName=cluster, tags=ecs_tags)
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(ecs, c))

    family = ctx.unique_name("sim2real-us-extrev-")
    first = _external_revision(ecs, family, "first")
    ctx.on_cleanup(lambda a=first: _drop_revision(ecs, a))
    _revision_arn(ctx, family, first)
    second = _external_revision(ecs, family, "second")
    ctx.on_cleanup(lambda a=second: _drop_revision(ecs, a))
    _revision_arn(ctx, family, second)
    fargate_family = ctx.unique_name("sim2real-us-fgonly-")
    fargate_only = ecs.register_task_definition(
        family=fargate_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "worker", "image": _IMAGE, "essential": True, "command": ["echo", "fargate"]}
        ],
        tags=ecs_tags,
    )["taskDefinition"]
    ctx.on_cleanup(lambda a=fargate_only["taskDefinitionArn"]: _drop_revision(ecs, a))
    fargate_arn = _revision_arn(ctx, fargate_family, fargate_only["taskDefinitionArn"])
    assert len({first, second, fargate_arn}) == 3, (
        f"the three registered revisions share an ARN: {first!r}, {second!r}, {fargate_arn!r}"
    )
    assert "EXTERNAL" not in fargate_only.get("compatibilities", ["EXTERNAL"]), (
        f"the awsvpc revision lists compatibilities {fargate_only.get('compatibilities')!r}"
    )

    service = ctx.unique_name("sim2real-us-svc-")
    created = ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=first,
        desiredCount=0,
        launchType="EXTERNAL",
        tags=ecs_tags,
    )["service"]
    ctx.on_cleanup(lambda s=service: _remove_service(ctx, ecs, cluster, s))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:service/"
        rf"{re.escape(cluster)}/{re.escape(service)}",
        created["serviceArn"],
    ), f"unexpected service ARN: {created['serviceArn']!r}"
    assert (created["launchType"], created["taskDefinition"]) == ("EXTERNAL", first), (
        f"the new service reads {created['launchType']!r} on {created['taskDefinition']!r}"
    )

    # Positive control: an EXTERNAL revision of the same shape is accepted.
    ecs.update_service(cluster=cluster, service=service, taskDefinition=second)
    _until(
        ctx,
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"][0],
        lambda s: s["taskDefinition"] == second,
        cap_s=60,
        what="the service on the second EXTERNAL revision",
    )

    got = _refusal(
        lambda: ecs.update_service(cluster=cluster, service=service, taskDefinition=fargate_arn)
    )
    assert got == (
        "InvalidParameterException",
        "Task definition does not support launch_type EXTERNAL.",
    ), f"UpdateService of an EXTERNAL service to a FARGATE-only revision answered {got!r}"

    after = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    assert (after["launchType"], after["taskDefinition"]) == ("EXTERNAL", second), (
        f"after the refused update the service reads {after['launchType']!r} "
        f"on {after['taskDefinition']!r}"
    )
    revisions = sorted({d["taskDefinition"] for d in after["deployments"]})
    assert fargate_arn not in revisions and second in revisions, (
        f"deployments after the refused update name {revisions!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
