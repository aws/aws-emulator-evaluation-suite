"""early-success-deployment-freezes-task-counts-at-completion."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "early-success-deployment-freezes-task-counts-at-completion"
GROUP = "service-deployment"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DESIRED = 2
_TERMINAL = ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + min(budget_s, max(30.0, (ctx.time_left() or budget_s) - 60.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _deployment(ecs, arn: str) -> dict:
    return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]


def _counts(dep: dict) -> dict:
    """The task counts a deployment reports for its target and each source revision."""
    def row(rev):
        return (rev["requestedTaskCount"], rev["runningTaskCount"], rev["pendingTaskCount"])

    return {
        "target": row(dep["targetServiceRevision"]),
        "sources": sorted((r["arn"], row(r)) for r in dep.get("sourceServiceRevisions", [])),
    }


def _deployment_arns(ecs, cluster: str, service: str) -> set[str]:
    arns, token = set(), None
    while True:
        page = ecs.list_service_deployments(
            cluster=cluster, service=service, **({"nextToken": token} if token else {})
        )
        arns.update(d["serviceDeploymentArn"] for d in page.get("serviceDeployments", []))
        token = page.get("nextToken")
        if not token:
            return arns


def _running_on(ecs, cluster: str, service: str, task_definition: str) -> tuple[int, int]:
    """Live ``(tasks on task_definition, tasks on any other revision)`` the service runs."""
    arns, token = [], None
    while True:
        page = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING",
                              **({"nextToken": token} if token else {}))
        arns.extend(page["taskArns"])
        token = page.get("nextToken")
        if not token:
            break
    if not arns:
        return 0, 0
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
    mine = sum(1 for t in tasks if t["lastStatus"] == "RUNNING" and t["taskDefinitionArn"] == task_definition)
    return mine, len(tasks) - mine


def _first_task_on(ecs, cluster: str, service: str, task_definition: str) -> str:
    """The ARN of one RUNNING task the service runs on ``task_definition``."""
    arns = ecs.list_tasks(cluster=cluster, serviceName=service, desiredStatus="RUNNING")["taskArns"]
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"] if arns else []
    mine = sorted(t["taskArn"] for t in tasks if t["taskDefinitionArn"] == task_definition)
    assert len(mine) == _DESIRED, f"{len(mine)} task(s) run on the first revision, {_DESIRED} expected"
    return mine[0]


def _delete_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE and its tasks are gone."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 420
    pause = 2.0
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        left = ecs.list_tasks(cluster=cluster, serviceName=service)["taskArns"] if found else []
        if (not found or found[0]["status"] == "INACTIVE") and not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still has {len(left)} task(s) 420 s after delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rolling deployment with early success criteria reports them back and completes early: DEFERRED
    while a protected source task still runs, BLOCKING only once sources are gone. Its task counts then
    stay a snapshot from completion while the service cleans up sources or scales.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/early-success-criteria.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])

    sg_name = ctx.unique_name("sim2real-ecsearly-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real idle tasks, egress only",
        VpcId=net.vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": sg_name}],
        }],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))

    cluster = ecs.create_cluster(
        clusterName=ctx.unique_name("sim2real-ecsearly-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecsearly-td-")
    revisions = []
    for label in ("one", "two", "three"):
        arn = ecs.register_task_definition(
            family=family,
            networkMode="awsvpc",
            requiresCompatibilities=["FARGATE"],
            cpu="256",
            memory="512",
            containerDefinitions=[{
                "name": "idle", "image": _IMAGE, "essential": True, "stopTimeout": 2,
                "command": ["sleep", "3600"], "environment": [{"name": "REVISION", "value": label}],
            }],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException"))
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a), "ClientException"))
        revisions.append(arn)

    service = ctx.unique_name("sim2real-ecsearly-svc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=revisions[0],
        desiredCount=_DESIRED,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": subnets, "securityGroups": [sg_id], "assignPublicIp": "ENABLED",
        }},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_service(ecs, cluster, service))
    _wait_for(
        ctx, lambda: _running_on(ecs, cluster, service, revisions[0]), lambda c: c == (_DESIRED, 0),
        "the first revision's tasks to run", 600,
    )

    seen = _deployment_arns(ecs, cluster, service)
    early: set[str] = set()

    def roll_out(cleanup: str, target: str) -> tuple[str, dict]:
        """Deploy ``target`` with early success criteria; return the deployment and its counts at completion."""
        nonlocal seen
        criteria = {"enable": True, "healthyPercent": 50, "sourceServiceRevisionCleanup": cleanup}
        ecs.update_service(
            cluster=cluster,
            service=service,
            taskDefinition=target,
            deploymentConfiguration={
                "strategy": "ROLLING",
                "minimumHealthyPercent": 50,
                "maximumPercent": 150,
                "earlySuccessCriteria": criteria,
            },
        )
        new = _wait_for(
            ctx, lambda: _deployment_arns(ecs, cluster, service) - seen, lambda a: len(a) == 1,
            f"the {cleanup} deployment to list", 180,
        )
        arn = next(iter(new))
        seen |= new
        early.add(arn)
        done = _wait_for(
            ctx, lambda: _deployment(ecs, arn), lambda d: d["status"] in _TERMINAL,
            f"the {cleanup} deployment to finish", 900,
        )
        assert done["status"] == "SUCCESSFUL", f"the {cleanup} deployment ended {done['status']!r}"
        echoed = done.get("deploymentConfiguration", {}).get("earlySuccessCriteria")
        assert echoed == criteria, f"the {cleanup} deployment reports early success criteria {echoed!r}"
        at_completion = _counts(done)
        assert at_completion["target"][1] >= 1, (
            f"the {cleanup} deployment completed with target counts {at_completion['target']!r}, "
            "fewer than 50% of 2 running"
        )
        return arn, at_completion

    # DEFERRED: one source task is scale-in protected, so the deployment can complete only by leaving
    # it running; once released, ECS stops it outside the deployment and the snapshot keeps it.
    protected = _first_task_on(ecs, cluster, service, revisions[0])
    held = ecs.update_task_protection(
        cluster=cluster, tasks=[protected], protectionEnabled=True, expiresInMinutes=30,
    )
    released = []

    def release() -> None:
        """Turn the source task's scale-in protection off once; a running task answers no failure."""
        if released:
            return
        got = ecs.update_task_protection(cluster=cluster, tasks=[protected], protectionEnabled=False)
        assert got["failures"] == [], f"releasing task protection answered failures {got['failures']!r}"
        released.append(protected)

    ctx.on_cleanup(release)
    assert [t["protectionEnabled"] for t in held["protectedTasks"]] == [True] and held["failures"] == [], (
        f"protecting one source task answered {held['protectedTasks']!r}, failures {held['failures']!r}"
    )
    deferred, deferred_snapshot = roll_out("DEFERRED", revisions[1])
    still = [row for _, row in deferred_snapshot["sources"] if row[1]]
    assert still, (
        f"DEFERRED completed with no source task running despite a protected one: {deferred_snapshot['sources']!r}"
    )
    release()
    _wait_for(
        ctx, lambda: _running_on(ecs, cluster, service, revisions[1]), lambda c: c == (_DESIRED, 0),
        "the protected source task to be cleaned up after DEFERRED completed", 900,
    )
    later = _counts(_deployment(ecs, deferred))
    assert later == deferred_snapshot, (
        f"the completed DEFERRED deployment's task counts moved from {deferred_snapshot!r} to {later!r} "
        "after its source task was cleaned up"
    )

    # BLOCKING: sources are gone before completion; the service then scales past the deployment's counts.
    blocking, blocking_snapshot = roll_out("BLOCKING", revisions[2])
    leftover = [row for _, row in blocking_snapshot["sources"] if row[1]]
    assert leftover == [], (
        f"BLOCKING completed while source revisions still ran tasks: {blocking_snapshot['sources']!r}"
    )
    ecs.update_service(cluster=cluster, service=service, desiredCount=_DESIRED + 1)
    _wait_for(
        ctx, lambda: _running_on(ecs, cluster, service, revisions[2]), lambda c: c == (_DESIRED + 1, 0),
        f"the service to scale to {_DESIRED + 1} after BLOCKING completed", 900,
    )
    live = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    assert live["runningCount"] == _DESIRED + 1, (
        f"DescribeServices reports {live['runningCount']} running after scaling to {_DESIRED + 1}"
    )
    later = _counts(_deployment(ecs, blocking))
    assert later == blocking_snapshot and later["target"][1] != live["runningCount"], (
        f"the completed BLOCKING deployment's task counts moved from {blocking_snapshot!r} to {later!r} "
        f"while the service scaled to {live['runningCount']} running"
    )

    successful = set()
    token = None
    while True:
        page = ecs.list_service_deployments(
            cluster=cluster, service=service, status=["SUCCESSFUL"], **({"nextToken": token} if token else {})
        )
        successful.update(d["serviceDeploymentArn"] for d in page.get("serviceDeployments", []))
        token = page.get("nextToken")
        if not token:
            break
    missing = [_deployment(ecs, a)["status"] for a in sorted(early - successful)]
    assert len(early) == 2 and missing == [], (
        f"ListServiceDeployments filtered by SUCCESSFUL omits early-completed deployments reading {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
