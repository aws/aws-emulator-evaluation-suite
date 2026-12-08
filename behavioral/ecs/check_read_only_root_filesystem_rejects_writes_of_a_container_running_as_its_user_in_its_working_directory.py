"""read-only-root-filesystem-rejects-writes-of-a-container-running-as-its-user-in-its-working-directory."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = (
    "read-only-root-filesystem-rejects-writes-of-a-container-running-as-its-user-in-its-working-directory"
)
GROUP = "container-runtime"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PREFIX = "run"
_USER = "1000"
_WORKDIR = "/tmp"
# Both containers run this; `w` lands in the working directory, which uid 1000 may write.
_SCRIPT = "id -u; pwd; touch /x 2>&1 || echo ro; touch w 2>&1 && echo wrote || echo ro-w"
_TAG = [{"key": "sim2real", "value": CHECK}]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Fargate container run as user 1000 in /tmp with readonlyRootFilesystem gets EROFS for
    every write, even in its working directory; a twin without the flag writes there.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    net = ctx.network()

    group = ctx.unique_name("sim2real-ecs-ro-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
    role_arn = _execution_role(ctx, iam, [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": group_arn},
    ])

    cluster = ctx.unique_name("sim2real-ecs-ro-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))

    def container(name: str, read_only: bool, **extra) -> dict:
        return {"name": name, "image": _IMAGE, "user": _USER, "workingDirectory": _WORKDIR,
                "readonlyRootFilesystem": read_only, "command": ["sh", "-c", _SCRIPT],
                "logConfiguration": {"logDriver": "awslogs", "options": {
                    "awslogs-group": group, "awslogs-region": ctx.region,
                    "awslogs-stream-prefix": _PREFIX}}, **extra}

    # The twin differs only in readonlyRootFilesystem; the locked container waits for it to exit
    # so its own exit, which stops the task, cannot cut the twin short.
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecs-ro-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        executionRoleArn=role_arn,
        containerDefinitions=[
            container("twin", False, essential=False),
            container("locked", True, essential=True,
                      dependsOn=[{"containerName": "twin", "condition": "COMPLETE"}]),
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
    assert exits == {"twin": 0, "locked": 0}, f"container exit codes {exits!r}, expected both 0"

    task_id = task_arn.rsplit("/", 1)[-1]
    twin = _wait(ctx, lambda: _stream_lines(logs, group, f"{_PREFIX}/twin/{task_id}"),
                 lambda ls: len(ls) >= 5, "five lines from the twin container")
    locked = _wait(ctx, lambda: _stream_lines(logs, group, f"{_PREFIX}/locked/{task_id}"),
                   lambda ls: len(ls) >= 6, "six lines from the read-only container")

    # Positive control: same user, directory and script with a writable root.
    assert _errnos(twin) == [_USER, _WORKDIR, "EACCES", "ro", "wrote"], (
        f"the twin with a writable root should print {_USER}, then {_WORKDIR}, be denied / by "
        f"permissions and write its working directory, in that order; it logged {twin!r}"
    )
    assert _errnos(locked) == [_USER, _WORKDIR, "EROFS", "ro", "EROFS", "ro-w"], (
        f"the read-only container should print {_USER}, then {_WORKDIR}, and get a read-only "
        f"refusal for / and then for its working directory, in that order; it logged {locked!r}"
    )


def _errnos(lines: list[str]) -> list[str]:
    """Each line, with a failed write's message reduced to the errno its strerror text names."""
    phrases = {": Permission denied": "EACCES", ": Read-only file system": "EROFS"}
    return [next((code for tail, code in phrases.items() if line.endswith(tail)), line)
            for line in lines]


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


def _stream_lines(logs, group: str, stream: str) -> list[str]:
    """Every message in one log stream from its head; an absent stream reads as empty."""
    try:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"].rstrip("\n") for e in events]


def _execution_role(ctx, iam, statements: list[dict]) -> str:
    """A task execution role trusted by ECS tasks, holding only the given inline statements."""
    name = ctx.unique_name("sim2real-ecs-ro-exec-")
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
