"""blue-green-rollout-completes-only-after-bake-with-blue-tasks-stopped."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-rollout-completes-only-after-bake-with-blue-tasks-stopped"
GROUP = "deployments"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_BAKE_MINUTES = 1
_FAILED_DEPLOYMENT = {"STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, what: str, ctx, cap_s: float, show=repr, interval_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and ``show(last value)`` when time runs out."""
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {show(value)}")
        time.sleep(interval_s)
        value = read()
    return value


def _register(ecs, family: str, marker: str) -> str:
    return ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[
            {
                "name": "app",
                "image": _IMAGE,
                "essential": True,
                "command": ["sleep", "3600"],
                "environment": [{"name": "REVISION_MARKER", "value": marker}],
            }
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _tasks(ecs, cluster: str, service: str, status: str) -> list[dict]:
    arns: list[str] = []
    for page in ecs.get_paginator("list_tasks").paginate(
        cluster=cluster, serviceName=service, desiredStatus=status
    ):
        arns.extend(page["taskArns"])
    if not arns:
        return []
    return ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]


def _delete_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + 240
    while True:
        svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
        gone = not svc or svc[0]["status"] == "INACTIVE"
        if gone and not _tasks(ecs, cluster, service, "RUNNING"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still draining after 240s: {svc[0]['status']!r}")
        time.sleep(2)


def _delete_group(ec2, group_id: str) -> None:
    # A task's network interface can hold the group for a while after the task stops.
    delay = 2.0
    for _ in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"security group {group_id} still in use after 10 attempts")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A blue/green service update reports rolloutState COMPLETED only once the green tasks run,
    the bake time after them has elapsed and the blue revision's tasks are stopped.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/deployment-type-blue-green.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    cluster = ctx.unique_name("sim2real-bgbake-")
    service = ctx.unique_name("sim2real-bgbake-svc-")
    family = ctx.unique_name("sim2real-bgbake-td-")

    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-bgbake-sg-"),
        Description="sim2real tasks with no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group(ec2, gid))

    blue_td = _register(ecs, family, "blue")
    ctx.on_cleanup(lambda arn=blue_td: _drop_task_definition(ecs, arn))
    green_td = _register(ecs, family, "green")
    ctx.on_cleanup(lambda arn=green_td: _drop_task_definition(ecs, arn))

    network = {
        "awsvpcConfiguration": {
            "subnets": net.subnet_ids[:2],
            "securityGroups": [group_id],
            "assignPublicIp": "ENABLED",
        }
    }
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=blue_td,
        desiredCount=1,
        launchType="FARGATE",
        networkConfiguration=network,
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": _BAKE_MINUTES},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))

    def _service() -> dict:
        return ecs.describe_services(cluster=cluster, services=[service])["services"][0]

    def _rollouts(svc: dict) -> str:
        return repr([(d.get("rolloutState"), d.get("rolloutStateReason")) for d in svc["deployments"]])

    def _completed(svc: dict) -> bool:
        deps = svc["deployments"]
        failed = [d for d in deps if d.get("rolloutState") == "FAILED"]
        if failed:
            raise AssertionError(f"a deployment's rollout FAILED: {failed[0].get('rolloutStateReason')!r}")
        return len(deps) == 1 and deps[0].get("rolloutState") == "COMPLETED"

    _poll(_service, _completed, what="the first deployment COMPLETED", ctx=ctx, cap_s=600, show=_rollouts)
    blue_running = _tasks(ecs, cluster, service, "RUNNING")
    assert [t["taskDefinitionArn"] for t in blue_running] == [blue_td], (
        f"before the update the running tasks used {[t['taskDefinitionArn'] for t in blue_running]!r}"
    )
    blue_task = blue_running[0]["taskArn"]

    updated = ecs.update_service(cluster=cluster, service=service, taskDefinition=green_td)["service"]
    primary = [d for d in updated["deployments"] if d["status"] == "PRIMARY"]
    assert len(primary) == 1 and primary[0]["taskDefinition"] == green_td, (
        f"the update's PRIMARY deployment was {primary!r}, expected one on the green revision"
    )
    green_deployment_id = primary[0]["id"]

    def _green_running(svc: dict) -> bool:
        _completed(svc)
        return any(t["taskDefinitionArn"] == green_td for t in _tasks(ecs, cluster, service, "RUNNING"))

    # Control: within the bake time after a green task runs, the blue task still runs and the
    # update's rollout is not yet COMPLETED.
    baking = _poll(_service, _green_running, what="a green task running", ctx=ctx, cap_s=600, show=_rollouts)
    green_deployment = [d for d in baking["deployments"] if d["id"] == green_deployment_id]
    assert [d.get("rolloutState") for d in green_deployment] == ["IN_PROGRESS"], (
        f"with a green task just running the update's rollout reads {_rollouts(baking)}, "
        "expected IN_PROGRESS until the bake time is spent"
    )
    blue_during = ecs.describe_tasks(cluster=cluster, tasks=[blue_task])["tasks"][0]
    assert blue_during["lastStatus"] == "RUNNING", (
        f"with a green task just running the blue task is {blue_during['lastStatus']!r}, "
        "expected RUNNING through the bake time"
    )

    final = _poll(_service, _completed, what="the update COMPLETED", ctx=ctx, cap_s=900, show=_rollouts)
    deployment = final["deployments"][0]
    assert deployment["id"] == green_deployment_id, (
        f"the remaining deployment is {deployment['id']!r}, not the update's deployment"
    )
    assert deployment["taskDefinition"] == green_td and final["taskDefinition"] == green_td, (
        f"after COMPLETED the service runs {final['taskDefinition']!r}, expected the green revision"
    )
    assert deployment["runningCount"] == 1 and final["runningCount"] == 1, (
        f"after COMPLETED runningCount is {final['runningCount']!r}, expected 1"
    )

    running = _tasks(ecs, cluster, service, "RUNNING")
    assert [t["taskDefinitionArn"] for t in running] == [green_td], (
        f"after COMPLETED the running tasks use {[t['taskDefinitionArn'] for t in running]!r}, "
        "expected only the green revision"
    )
    stopped_blue = ecs.describe_tasks(cluster=cluster, tasks=[blue_task])["tasks"][0]
    assert stopped_blue["desiredStatus"] == "STOPPED", (
        f"the blue task's desiredStatus is {stopped_blue['desiredStatus']!r} once the rollout "
        "COMPLETED, expected 'STOPPED'"
    )

    def _update_deployment() -> dict | None:
        summaries = ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]
        arns = [s["serviceDeploymentArn"] for s in summaries]
        if not arns:
            return None
        described = ecs.describe_service_deployments(serviceDeploymentArns=arns)["serviceDeployments"]
        replacing = [d for d in described if d.get("sourceServiceRevisions")]
        return replacing[0] if len(replacing) == 1 else None

    def _successful(d: dict | None) -> bool:
        if d is not None and d["status"] in _FAILED_DEPLOYMENT:
            raise AssertionError(f"the update's service deployment ended {d['status']!r}")
        return d is not None and d["status"] == "SUCCESSFUL" and d.get("finishedAt") is not None

    sd = _poll(
        _update_deployment,
        _successful,
        what="the update's service deployment SUCCESSFUL",
        ctx=ctx,
        cap_s=120,
        show=lambda d: repr(None if d is None else (d["status"], d.get("statusReason"))),
    )
    sources = [s["arn"] for s in sd.get("sourceServiceRevisions", [])]
    assert len(sources) == 1 and sources[0] != sd["targetServiceRevision"]["arn"], (
        f"the update's service deployment replaced {len(sources)} source revision(s), expected 1"
    )
    assert sd["deploymentConfiguration"]["bakeTimeInMinutes"] == _BAKE_MINUTES, (
        f"the service deployment carries bakeTimeInMinutes "
        f"{sd['deploymentConfiguration'].get('bakeTimeInMinutes')!r}"
    )
    green_started = running[0]["startedAt"]
    # elapsed-bound: the bake time is a documented minimum between the green tasks and completion.
    baked_s = (sd["finishedAt"] - green_started).total_seconds()
    assert baked_s >= _BAKE_MINUTES * 60, (
        f"the deployment finished {baked_s:.0f}s after the green task started, sooner than the "
        f"{_BAKE_MINUTES * 60}s bake time"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
