"""platform-version-update-starts-a-deployment-and-keeps-the-scalable-target."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "platform-version-update-starts-a-deployment-and-keeps-the-scalable-target"
GROUP = "service-auto-scaling"
SERVICES = ["application-autoscaling", "ecs"]

# An AWS-published Amazon Linux image pinned by digest; desired count stays 0, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DIM = "ecs:service:DesiredCount"
_PINNED = "1.4.0"
_SETTLE_WAIT_S = 420.0


def _quiet(undo, *absent: str):
    """Cleanup that runs ``undo``; only the codes meaning the resource is already gone pass."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _poll(ctx, read, ok, label: str):
    """Repeat ``read`` until ``ok`` holds; raise with the final value when the time runs out."""
    left = ctx.time_left()
    span = _SETTLE_WAIT_S if left is None else max(20.0, min(_SETTLE_WAIT_S, left - 60.0))
    end = time.monotonic() + span
    wait = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label} not seen within {span:.0f}s; final read {value!r}")
        time.sleep(wait)
        wait = min(wait * 2, 10.0)


def _primary(service: dict) -> dict:
    found = [d for d in service["deployments"] if d["status"] == "PRIMARY"]
    assert len(found) == 1, f"expected one PRIMARY deployment, the service lists {service['deployments']!r}"
    return found[0]


def _rollouts(ecs, cluster: str, name: str) -> list:
    out, token = [], None
    while True:
        page = ecs.list_service_deployments(cluster=cluster, service=name, **({"nextToken": token} if token else {}))
        out.extend(page["serviceDeployments"])
        token = page.get("nextToken")
        if not token:
            return out


def _bounds(aas, resource: str) -> list:
    got = aas.describe_scalable_targets(ServiceNamespace="ecs", ResourceIds=[resource], ScalableDimension=_DIM)
    return [(t["ResourceId"], t["MinCapacity"], t["MaxCapacity"]) for t in got["ScalableTargets"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateService naming a platformVersion starts a new deployment on that platform version, a
    desired-count-only update does not, and the service's scalable target keeps its bounds throughout.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
    """
    ecs, aas = ctx.client("ecs"), ctx.client("application-autoscaling")
    net = ctx.network()
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-xsvc-pvc-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_quiet(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-pvf-"), networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", tags=label,
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["true"]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _unregister(arn=family) -> None:
        _quiet(lambda: ecs.deregister_task_definition(taskDefinition=arn), "ClientException")()
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_unregister)

    name = ctx.unique_name("sim2real-xsvc-pvs-")
    ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=family, desiredCount=0, launchType="FARGATE",
        platformVersion="LATEST", tags=label,
        networkConfiguration={"awsvpcConfiguration": {"subnets": net.subnet_ids[:2],
                                                      "securityGroups": [net.security_group_id],
                                                      "assignPublicIp": "DISABLED"}},
    )

    def _remove(n=name) -> None:
        ecs.delete_service(cluster=cluster, service=n, force=True)
        ecs.get_waiter("services_inactive").wait(cluster=cluster, services=[n],
                                                 WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    ctx.on_cleanup(_quiet(_remove, "ServiceNotFoundException"))

    resource = f"service/{cluster}/{name}"
    aas.register_scalable_target(ServiceNamespace="ecs", ResourceId=resource, ScalableDimension=_DIM,
                                 MinCapacity=0, MaxCapacity=2)
    ctx.on_cleanup(_quiet(lambda: aas.deregister_scalable_target(
        ServiceNamespace="ecs", ResourceId=resource, ScalableDimension=_DIM), "ObjectNotFoundException"))
    want = [(resource, 0, 2)]
    assert _poll(ctx, lambda: _bounds(aas, resource), lambda b: b == want, "the scalable target") == want

    first = _poll(ctx, lambda: _rollouts(ecs, cluster, name),
                  lambda ds: len(ds) == 1 and ds[0]["status"] == "SUCCESSFUL", "the first deployment settling")
    opening = _primary(ecs.describe_services(cluster=cluster, services=[name])["services"][0])
    assert re.fullmatch(r"ecs-svc/\d+", opening["id"]), f"the first deployment id reads {opening['id']!r}"

    # Control: a desired-count-only update keeps the same PRIMARY deployment.
    same = _primary(ecs.update_service(cluster=cluster, service=name, desiredCount=0)["service"])
    assert same["id"] == opening["id"], (
        f"a desired-count-only update moved PRIMARY from {opening['id']!r} to {same['id']!r}")

    moved = _primary(ecs.update_service(cluster=cluster, service=name, platformVersion=_PINNED)["service"])
    assert re.fullmatch(r"ecs-svc/\d+", moved["id"]), f"the new PRIMARY deployment id reads {moved['id']!r}"
    assert moved["id"] != opening["id"], f"naming platformVersion kept PRIMARY {moved['id']!r}"
    assert moved.get("platformVersion") == _PINNED, (
        f"the new PRIMARY deployment reads platformVersion {moved.get('platformVersion')!r}")

    known = {d["serviceDeploymentArn"] for d in first}
    fresh = _poll(ctx, lambda: [d for d in _rollouts(ecs, cluster, name) if d["serviceDeploymentArn"] not in known],
                  lambda ds: len(ds) == 1 and ds[0]["status"] == "SUCCESSFUL",
                  "the platform-version deployment settling")
    owner = rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}"
    scope = rf"{re.escape(cluster)}/{re.escape(name)}/[A-Za-z0-9_-]+"
    rollout, target = fresh[0]["serviceDeploymentArn"], fresh[0]["targetServiceRevisionArn"]
    assert re.fullmatch(rf"{owner}:service-deployment/{scope}", rollout), f"service deployment ARN has shape {rollout!r}"
    assert re.fullmatch(rf"{owner}:service-revision/{scope}", target), f"service revision ARN has shape {target!r}"
    revision = ecs.describe_service_revisions(serviceRevisionArns=[target])["serviceRevisions"][0]
    assert revision["serviceRevisionArn"] == target, "DescribeServiceRevisions answered a different revision"
    assert revision.get("platformVersion") == _PINNED, (
        f"the new deployment's revision reads platformVersion {revision.get('platformVersion')!r}")

    after = _bounds(aas, resource)
    assert after == want, f"after the new deployment the scalable target reads {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
