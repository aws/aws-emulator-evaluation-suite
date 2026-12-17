"""success-dependency-on-failing-init-container-fails-service-rollout."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "success-dependency-on-failing-init-container-fails-service-rollout"
GROUP = "container-dependencies"
SERVICES = ["ecs"]

# The AWS-published Amazon Linux 2023 image, pinned by its multi-architecture index digest.
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_OBSERVE_BUDGET_S = 600


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, what: str, budget_s: float):
    """Poll ``read()`` until it returns something truthy, backing off from 2 s, under time_left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, max(left - 5, 10)) if left is not None else budget_s)
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _delete_security_group(ec2, group_id: str) -> None:
    """Delete the group once the task ENIs that used it are released; bounded, with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drain_services(ctx, ecs, cluster: str, services: list[str]) -> None:
    """Scale each service to zero, delete it and wait until all are inactive and every task stopped."""
    for service in services:
        try:
            ecs.update_service(cluster=cluster, service=service, desiredCount=0)
            ecs.delete_service(cluster=cluster, service=service, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                     "ServiceNotActiveException"):
                raise

    def gone():
        described = ecs.describe_services(cluster=cluster, services=services)["services"]
        if any(s["status"] != "INACTIVE" for s in described):
            return False
        if ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]:
            return False
        stopped = ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
        if not stopped:
            return True
        tasks = ecs.describe_tasks(cluster=cluster, tasks=stopped[:100])["tasks"]
        return all(t["lastStatus"] == "STOPPED" for t in tasks)

    _wait(ctx, gone, f"services {services} and their tasks to stop", 600)


def _register(ecs, family: str, init_exit: int) -> str:
    """A Fargate definition whose essential app waits on init exiting 0; init exits ``init_exit``."""
    td = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        tags=[{"key": "sim2real", "value": CHECK}],
        containerDefinitions=[
            {"name": "init", "image": _IMAGE, "essential": False,
             "command": ["sh", "-c", f"sleep 45; exit {init_exit}"]},
            {"name": "app", "image": _IMAGE, "essential": True,
             "command": ["sh", "-c", "sleep 3600"],
             "dependsOn": [{"containerName": "init", "condition": "SUCCESS"}]},
        ],
    )["taskDefinition"]
    return td["taskDefinitionArn"]


def _drop_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _containers(task) -> dict:
    return {c["name"]: c for c in task["containers"]}


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An essential container that depends on a non-essential one exiting 0 is never started when it
    exits 1: each task stops as failed to start and the circuit breaker fails the rollout, while the
    same service whose init exits 0 runs its app and completes.
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-ecsdep-")
    failing, control = f"{name}-f", f"{name}-c"

    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real tasks without inbound access", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    assert sg.startswith("sg-"), f"CreateSecurityGroup returned GroupId {sg!r}"
    ctx.on_cleanup(lambda gid=sg: _delete_security_group(ec2, gid))

    cluster_arn = ecs.create_cluster(
        clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    assert cluster_arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{name}", (
        f"CreateCluster returned an ARN of unexpected shape: {cluster_arn!r}")

    arns = {}
    for svc_name, init_exit in ((failing, 1), (control, 0)):
        arn = _register(ecs, svc_name, init_exit)
        ctx.on_cleanup(lambda a=arn: _drop_definition(ecs, a))
        assert arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{svc_name}:1", (
            f"RegisterTaskDefinition returned an ARN of unexpected shape: {arn!r}")
        arns[svc_name] = arn

    created: list[str] = []
    ctx.on_cleanup(lambda: _drain_services(ctx, ecs, name, created), holds_earlier=True)
    for svc_name in (failing, control):
        ecs.create_service(
            cluster=name, serviceName=svc_name, taskDefinition=arns[svc_name], desiredCount=1,
            launchType="FARGATE",
            deploymentConfiguration={"deploymentCircuitBreaker": {"enable": True, "rollback": False}},
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": list(net.subnet_ids)[:2], "securityGroups": [sg],
                "assignPublicIp": "ENABLED"}},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        created.append(svc_name)

    left = ctx.time_left()
    budget = min(_OBSERVE_BUDGET_S, left - 300) if left is not None else _OBSERVE_BUDGET_S
    deadline = time.monotonic() + max(budget, 60)
    rollout = {}
    seen_app_running = []
    n = 0
    delay = 2.0
    while True:
        services = {s["serviceName"]: s for s in
                    ecs.describe_services(cluster=name, services=[failing, control])["services"]}
        rollout = {k: v["deployments"][0] for k, v in services.items()}
        running = services[failing]["runningCount"]
        assert running == 0, f"the failing service reported runningCount {running!r}"
        if n % 3 == 0:
            task_arns = ecs.list_tasks(cluster=name, serviceName=failing)["taskArns"]
            if task_arns:
                for t in ecs.describe_tasks(cluster=name, tasks=task_arns)["tasks"]:
                    app = _containers(t)["app"]["lastStatus"]
                    if t["lastStatus"] == "RUNNING" or app == "RUNNING":
                        seen_app_running.append((t["lastStatus"], app))
        n += 1
        assert rollout[failing].get("rolloutState") != "COMPLETED", (
            f"the failing service's rollout completed: {rollout[failing]!r}")
        assert rollout[control].get("rolloutState") != "FAILED", (
            f"the control service's rollout failed: {rollout[control]!r}")
        if (rollout[failing].get("rolloutState") == "FAILED"
                and rollout[control].get("rolloutState") == "COMPLETED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"rollouts did not settle: {rollout!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)

    assert seen_app_running == [], (
        f"a failing-service task reached RUNNING, or started its app: {seen_app_running!r}")
    failed = rollout[failing]
    assert failed.get("rolloutStateReason") == "ECS deployment circuit breaker: tasks failed to start.", (
        f"rolloutStateReason was {failed.get('rolloutStateReason')!r}")
    assert failed["failedTasks"] >= 3, f"the rollout failed after {failed['failedTasks']!r} failed tasks"
    ok = rollout[control]
    assert ok["runningCount"] == 1 and ok["failedTasks"] == 0, f"control deployment was {ok!r}"

    def stopped_failures():
        arns_ = ecs.list_tasks(cluster=name, serviceName=failing, desiredStatus="STOPPED")["taskArns"]
        if len(arns_) < 3:
            return None
        tasks = ecs.describe_tasks(cluster=name, tasks=arns_)["tasks"]
        done = [t for t in tasks if t["lastStatus"] == "STOPPED"]
        return done if len(done) >= 3 else None

    for t in _wait(ctx, stopped_failures, "three stopped tasks of the failing service", 120):
        c = _containers(t)
        assert (t.get("stopCode"), t.get("stoppedReason")) == ("TaskFailedToStart", "Task failed to start"), (
            f"stopped task reported {(t.get('stopCode'), t.get('stoppedReason'))!r}")
        assert c["init"].get("exitCode") == 1, f"init exit code was {c['init'].get('exitCode')!r}"
        assert c["app"]["lastStatus"] == "STOPPED" and "exitCode" not in c["app"], (
            f"app container of a failed task was {c['app']!r}, expected stopped without an exit code")

    control_tasks = ecs.list_tasks(cluster=name, serviceName=control)["taskArns"]
    assert len(control_tasks) == 1, f"control service lists {len(control_tasks)} running tasks"
    t = ecs.describe_tasks(cluster=name, tasks=control_tasks)["tasks"][0]
    c = _containers(t)
    assert (t["lastStatus"], c["app"]["lastStatus"], c["init"].get("exitCode")) == ("RUNNING", "RUNNING", 0), (
        f"control task was {(t['lastStatus'], c['app']['lastStatus'], c['init'].get('exitCode'))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
