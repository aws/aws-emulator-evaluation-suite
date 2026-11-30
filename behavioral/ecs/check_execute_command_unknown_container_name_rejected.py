"""execute-command-unknown-container-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-command-unknown-container-name-rejected"
GROUP = "exec"
SERVICES = ["ecs"]

_TAG = "execute-command-unknown-container-name-rejected"
_CONTAINER = "shell"
_ABSENT_CONTAINER = "sidecar-that-is-not-there"
_NO_SUCH_CONTAINER = (
    "InvalidParameterException",
    "Unable to start session because the container doesn\u2019t exist. Specify a valid container and try again.",
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_task_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-ecs-xc")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    channels = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ssmmessages:CreateControlChannel",
                    "ssmmessages:CreateDataChannel",
                    "ssmmessages:OpenControlChannel",
                    "ssmmessages:OpenDataChannel",
                ],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="exec-channels", PolicyDocument=json.dumps(channels))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="exec-channels"), "NoSuchEntity")
    )
    return arn


def _run_task(ecs, **kwargs) -> str:
    """RunTask, retrying only while IAM has not yet made the new task role assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            resp = ecs.run_task(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClientException" and "assume" in str(exc) and attempt < 7:
                time.sleep(delay)
                delay = min(delay * 2, 15)
                continue
            raise
        assert not resp["failures"], f"RunTask reported failures: {resp['failures']!r}"
        return resp["tasks"][0]["taskArn"]
    raise AssertionError("RunTask never accepted the task role")


def _wait_exec_ready(ctx, ecs, cluster, task_arn) -> dict:
    """Poll until the task runs and its container's ExecuteCommandAgent reports RUNNING."""
    deadline = time.monotonic() + min(420, max(30, (ctx.time_left() or 600) - 120))
    task = {}
    while time.monotonic() < deadline:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            raise AssertionError(f"task stopped before exec was ready: {task.get('stoppedReason')!r}")
        agents = [
            a
            for c in task.get("containers", [])
            if c["name"] == _CONTAINER
            for a in c.get("managedAgents", [])
            if a["name"] == "ExecuteCommandAgent"
        ]
        if task["lastStatus"] == "RUNNING" and agents and agents[0].get("lastStatus") == "RUNNING":
            return task
        time.sleep(2)
    raise AssertionError(
        f"exec agent never reached RUNNING: task {task.get('lastStatus')!r}, "
        f"containers {[c.get('managedAgents') for c in task.get('containers', [])]!r}"
    )


def _stop_task(ctx, ecs, cluster, task_arn) -> None:
    ecs.stop_task(cluster=cluster, task=task_arn, reason="check teardown")
    deadline = time.monotonic() + min(240, max(30, (ctx.time_left() or 300) - 20))
    while time.monotonic() < deadline:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            return
        time.sleep(2)
    raise AssertionError(f"task did not reach STOPPED during teardown: {task['lastStatus']!r}")


def _delete_group(ec2, group_id) -> None:
    """Delete the group, waiting with backoff while the stopped task's interface still holds it."""
    delay = 2.0
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExecuteCommand naming a container the running task does not have is refused, while the same
    request naming the task's own container opens a session, and the task keeps running.
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()

    role_arn = _make_task_role(ctx, iam)

    sg_name = ctx.unique_name("sim2real-behav-ecs-xc-sg")
    sg = ec2.create_security_group(
        GroupName=sg_name,
        Description="sim2real exec task egress only",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": _TAG}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=sg: _delete_group(ec2, gid))

    cluster = ctx.unique_name("sim2real-behav-ecs-xc")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _TAG}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-behav-ecs-xc-td")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        taskRoleArn=role_arn,
        containerDefinitions=[
            {
                "name": _CONTAINER,
                "image": "public.ecr.aws/docker/library/busybox:stable",
                "essential": True,
                "command": ["sleep", "900"],
            }
        ],
        tags=[{"key": "sim2real", "value": _TAG}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td(arn=td_arn):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_td)

    task_arn = _run_task(
        ecs,
        cluster=cluster,
        taskDefinition=td_arn,
        launchType="FARGATE",
        enableExecuteCommand=True,
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": [net.subnet_ids[0]],
                "securityGroups": [sg],
                "assignPublicIp": "ENABLED",
            }
        },
        tags=[{"key": "sim2real", "value": _TAG}],
    )
    ctx.on_cleanup(lambda arn=task_arn: _stop_task(ctx, ecs, cluster, arn))

    task = _wait_exec_ready(ctx, ecs, cluster, task_arn)
    assert task["enableExecuteCommand"] is True, f"enableExecuteCommand: {task['enableExecuteCommand']!r}"

    got = _refusal(
        lambda: ecs.execute_command(
            cluster=cluster, task=task_arn, container=_ABSENT_CONTAINER, command="/bin/sh", interactive=True
        )
    )
    assert got == _NO_SUCH_CONTAINER, f"refusal for an absent container: {got!r}"

    opened = ecs.execute_command(
        cluster=cluster, task=task_arn, container=_CONTAINER, command="/bin/sh", interactive=True
    )
    session_id = opened["session"]["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: ssm.terminate_session(SessionId=sid))
    assert opened["containerName"] == _CONTAINER, f"session container: {opened['containerName']!r}"
    assert opened["taskArn"] == task_arn, "the session names a different task"

    after = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
    assert after["lastStatus"] == "RUNNING", f"task after the refusal: {after['lastStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
