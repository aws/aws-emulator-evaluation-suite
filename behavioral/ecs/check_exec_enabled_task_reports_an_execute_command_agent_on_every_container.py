"""exec-enabled-task-reports-an-execute-command-agent-on-every-container."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exec-enabled-task-reports-an-execute-command-agent-on-every-container"
GROUP = "execute-command"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_CONTAINERS = ("worker", "helper")
_MARK = [{"key": "sim2real", "value": "exec-agent-per-container"}]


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


def _poll(ctx, read, done, what: str, span: float):
    """Poll ``read()`` until ``done`` holds, inside the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (span if left is None else max(5.0, min(span, left - 15.0)))
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(2)


def _agents(task: dict) -> dict:
    """Container name to the ExecuteCommandAgent entries DescribeTasks reports for it."""
    return {
        c["name"]: [a for a in c.get("managedAgents", []) if a.get("name") == "ExecuteCommandAgent"]
        for c in task["containers"]
    }


def _stop_and_wait(ctx, ecs, cluster: str, arns: list) -> None:
    """Stop each task not yet STOPPED, then wait until all are; safe to call again after a stop."""
    for task in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]:
        if task["lastStatus"] != "STOPPED":
            ecs.stop_task(cluster=cluster, task=task["taskArn"], reason="sim2real cleanup")
    _poll(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
          lambda ts: all(t["lastStatus"] == "STOPPED" for t in ts), "every task reaching STOPPED", 240.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Fargate task launched with ECS Exec enabled reports a RUNNING ExecuteCommandAgent in the
    managedAgents of each of its containers; the same task definition launched without it reports none.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-exec.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    net = ctx.network()

    role_name = ctx.unique_name("sim2real-exec-agent-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "exec-agent-per-container"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    channels = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
                   "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="exec-channels", PolicyDocument=json.dumps(channels))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="exec-channels"), "NoSuchEntity"))

    cluster = ctx.unique_name("sim2real-exec-agent-")
    ecs.create_cluster(clusterName=cluster, tags=_MARK)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-exec-agent-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512", taskRoleArn=role_arn,
        containerDefinitions=[
            {"name": name, "image": _IMAGE, "essential": name == "worker", "command": ["sleep", "900"]}
            for name in _CONTAINERS
        ],
        tags=_MARK,
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire)

    network = {"awsvpcConfiguration": {
        "subnets": net.subnet_ids[:2], "securityGroups": [net.security_group_id],
        "assignPublicIp": "ENABLED"}}
    def _run_task(enable: bool) -> dict:
        for attempt in range(10):
            try:
                return ecs.run_task(
                    cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
                    enableExecuteCommand=enable, networkConfiguration=network, tags=_MARK,
                )
            except ClientError as exc:
                # A task role created moments ago is assumable by ECS only once IAM propagates it.
                msg = exc.response["Error"].get("Message", "")
                if "unable to assume the role" not in msg or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        raise AssertionError("unreachable")

    launched = []
    for enable in (True, False):
        out = _run_task(enable)
        assert out["failures"] == [] and len(out["tasks"]) == 1, (
            f"RunTask enableExecuteCommand={enable} placed {len(out['tasks'])} task(s), "
            f"failures {out['failures']!r}"
        )
        arn = out["tasks"][0]["taskArn"]
        ctx.on_cleanup(_teardown(lambda arn=arn: _stop_and_wait(ctx, ecs, cluster, [arn]),
                                 "ClusterNotFoundException"))
        launched.append(arn)
    enabled_arn, plain_arn = launched

    def _read() -> dict:
        return {t["taskArn"]: t for t in ecs.describe_tasks(cluster=cluster, tasks=launched)["tasks"]}

    def _settled(tasks: dict) -> bool:
        if any(t["lastStatus"] == "STOPPED" for t in tasks.values()):
            return True
        if not all(t["lastStatus"] == "RUNNING" for t in tasks.values()):
            return False
        agents = _agents(tasks[enabled_arn])
        return all(a and a[0].get("lastStatus") == "RUNNING" for a in agents.values())

    tasks = _poll(ctx, _read, _settled, "both tasks RUNNING with the exec agent connected", 420.0)
    states = {arn.rsplit("/", 1)[-1][:6]: t["lastStatus"] for arn, t in tasks.items()}
    assert all(t["lastStatus"] == "RUNNING" for t in tasks.values()), f"task states {states!r}"

    enabled, plain = tasks[enabled_arn], tasks[plain_arn]
    assert (enabled["enableExecuteCommand"], plain["enableExecuteCommand"]) == (True, False), (
        f"enableExecuteCommand reads {enabled['enableExecuteCommand']!r} and {plain['enableExecuteCommand']!r}"
    )
    on = _agents(enabled)
    assert sorted(on) == sorted(_CONTAINERS), f"the exec-enabled task lists containers {sorted(on)!r}"
    for name, entries in on.items():
        assert [a.get("lastStatus") for a in entries] == ["RUNNING"], (
            f"container {name!r} of the exec-enabled task reports ExecuteCommandAgent entries {entries!r}"
        )
    off = _agents(plain)
    assert sorted(off) == sorted(_CONTAINERS), f"the plain task lists containers {sorted(off)!r}"
    assert all(entries == [] for entries in off.values()), (
        f"the task launched without ECS Exec reports exec agents {off!r}"
    )

    _stop_and_wait(ctx, ecs, cluster, launched)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
