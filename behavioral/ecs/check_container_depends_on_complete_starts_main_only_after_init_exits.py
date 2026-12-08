"""container-depends-on-complete-starts-main-only-after-init-exits."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "container-depends-on-complete-starts-main-only-after-init-exits"
GROUP = "container-runtime"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PREFIX = "order"
_MAIN_EXIT = 4
_TAG = [{"key": "sim2real", "value": CHECK}]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An essential container that dependsOn a non-essential one with COMPLETE starts only after
    it exits: its log line follows the other's last line, and the task stops on main's exit 4.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDependency.html
    """
    ecs = ctx.client("ecs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    net = ctx.network()
    token = ctx.unique_name("t")

    group = ctx.unique_name("sim2real-ecs-dep-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
    role_arn = _execution_role(ctx, iam, [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": group_arn},
    ])

    cluster = ctx.unique_name("sim2real-ecs-dep-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))

    def container(name: str, script: str, **extra) -> dict:
        return {"name": name, "image": _IMAGE, "command": ["sh", "-c", script],
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": _PREFIX}}, **extra}

    # init holds its last line back, so a main started alongside it would log before that line.
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecs-dep-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        executionRoleArn=role_arn,
        containerDefinitions=[
            container("init", f"echo init-begin-{token}; sleep 10; echo init-end-{token}",
                      essential=False),
            container("main", f"echo main-{token}; exit {_MAIN_EXIT}", essential=True,
                      dependsOn=[{"containerName": "init", "condition": "COMPLETE"}]),
        ],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, td_arn))

    started = ecs.run_task(
        cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        tags=_TAG,
    )
    assert started.get("failures") == [] and len(started.get("tasks", [])) == 1, (
        f"RunTask should start exactly one task with no failures: {started.get('failures')!r}"
    )
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_task(ctx, ecs, cluster, task_arn))

    task = _wait(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0],
                 lambda t: t["lastStatus"] == "STOPPED", f"task {task_arn} to stop")
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"stopCode {task.get('stopCode')!r}, expected 'EssentialContainerExited'"
    )
    exits = {c["name"]: c.get("exitCode") for c in task["containers"]}
    assert exits == {"init": 0, "main": _MAIN_EXIT}, (
        f"container exit codes {exits!r}, expected init 0 and main {_MAIN_EXIT}"
    )

    task_id = task_arn.rsplit("/", 1)[-1]
    init = _wait(ctx, lambda: _stream_events(logs, group, f"{_PREFIX}/init/{task_id}"),
                 lambda es: len(es) >= 2, "both lines of the init container's log stream")
    main = _wait(ctx, lambda: _stream_events(logs, group, f"{_PREFIX}/main/{task_id}"),
                 lambda es: len(es) >= 1, "the main container's log line")
    assert [m for _, m in init] == [f"init-begin-{token}", f"init-end-{token}"], (
        f"init container logged {[m for _, m in init]!r}"
    )
    assert [m for _, m in main] == [f"main-{token}"], (
        f"main container logged {[m for _, m in main]!r}"
    )
    assert main[0][0] >= init[-1][0], (
        f"main logged at {main[0][0]} ms, before init's last line at {init[-1][0]} ms: main started "
        f"before the container it depends on with COMPLETE had exited"
    )


def _stream_events(logs, group: str, stream: str) -> list[tuple[int, str]]:
    """(timestamp, message) of every event in one stream from its head; absent reads as empty."""
    try:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [(e["timestamp"], e["message"].rstrip("\n")) for e in events]


def _undo(fn, *gone: str):
    """A cleanup that runs ``fn`` and returns quietly only on the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait(ctx, read, done, what: str, step: float = 2.0):
    """Read until ``done`` holds, within the time the runner leaves the check."""
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(left - 45.0, 10.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(step)


def _execution_role(ctx, iam, statements: list[dict]) -> str:
    """A task execution role trusted by ECS tasks, holding only the given inline statements."""
    name = ctx.unique_name("sim2real-ecs-dep-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="task-execution",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name,
                                                        PolicyName="task-execution"),
                         "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role is assumable; ECS assumes it only after
    # RunTask returns, so an unpropagated role would fail the task in the background.
    time.sleep(10)
    return arn


def _stop_task(ctx, ecs, cluster: str, task_arn: str) -> None:
    """Stop the task and wait until it reads STOPPED and its network interface is released."""
    try:
        ecs.stop_task(cluster=cluster, task=task_arn, reason="check teardown")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ClusterNotFoundException",
                                                 "InvalidParameterException"):
            raise
    _wait(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"],
          lambda ts: not ts or ts[0]["lastStatus"] == "STOPPED", f"task {task_arn} to stop")
    eni = _task_eni(ecs, cluster, task_arn)
    if eni:
        ec2 = ctx.client("ec2")
        _wait(ctx, lambda: _eni_present(ec2, eni), lambda present: not present,
              f"network interface of task {task_arn} to be released")


def _task_eni(ecs, cluster: str, task_arn: str) -> str | None:
    tasks = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"]
    for attachment in (tasks[0].get("attachments", []) if tasks else []):
        for detail in attachment.get("details", []):
            if detail["name"] == "networkInterfaceId":
                return detail["value"]
    return None


def _eni_present(ec2, eni: str) -> bool:
    try:
        return bool(ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
            return False
        raise


def _drop_task_definition(ecs, arn: str) -> None:
    """Deregister the revision, then delete it; a revision already deleted is gone."""
    ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions failed for {arn}: {failures!r}")


def _drop_cluster(ecs, cluster: str) -> None:
    """Delete the cluster, backing off while ECS still counts the stopped task in it."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "ClusterContainsTasksException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
