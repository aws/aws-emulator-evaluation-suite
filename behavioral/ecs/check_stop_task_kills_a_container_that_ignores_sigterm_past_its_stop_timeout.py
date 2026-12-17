"""stop-task-kills-a-container-that-ignores-sigterm-past-its-stop-timeout."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-task-kills-a-container-that-ignores-sigterm-past-its-stop-timeout"
GROUP = "task-lifecycle"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; every container only runs bash built-ins.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_GRACEFUL_CODE = 42
_HANDLER_DELAY_S = 8  # how long the TERM handler works before it exits with its own code
_KILLED_CODE = 137  # 128 + SIGKILL
_REASON = "stop timeout exercise"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _describe_task(ecs, cluster: str, arn: str) -> dict:
    tasks = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
    assert len(tasks) == 1, f"DescribeTasks returned {len(tasks)} task(s) for one task ARN"
    return tasks[0]


def _wait_task(ecs, cluster: str, arn: str, done, budget_s: float, what: str) -> dict:
    """Poll DescribeTasks until ``done(task)`` holds; raise naming the last status otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        task = _describe_task(ecs, cluster, arn)
        if done(task):
            return task
        if time.monotonic() > deadline:
            raise AssertionError(
                f"task never became {what} in {budget_s:.0f}s; last status "
                f"{task.get('lastStatus')!r}, stopped reason {task.get('stoppedReason')!r}"
            )
        time.sleep(2)


def _stopped_with_codes(task: dict) -> bool:
    if task.get("lastStatus") != "STOPPED":
        return False
    return all("exitCode" in c for c in task["containers"])


def _stop_quietly(ecs, cluster: str, arn: str) -> None:
    """Stop the task if it still runs and wait until it is STOPPED, so its ENI is released."""
    task = _describe_task(ecs, cluster, arn)
    if task.get("lastStatus") != "STOPPED":
        ecs.stop_task(cluster=cluster, task=arn, reason="cleanup")
        _wait_task(ecs, cluster, arn, lambda t: t.get("lastStatus") == "STOPPED", 240, "STOPPED")


def _delete_group(ec2, group_id: str) -> None:
    """Delete the security group once the stopped task's interface no longer holds it."""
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StopTask sends SIGTERM and kills each container still running at its own stopTimeout: a TERM
    handler that takes 8 seconds exits with its code under a 30-second timeout but reports 137 under
    a 2-second one, and a container that ignores SIGTERM reports 137.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    label = [{"key": "sim2real", "value": CHECK}]

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-sigterm-sg-"),
        Description="sim2real stop timeout task, no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g))

    cluster = ctx.unique_name("sim2real-sigterm-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    slow_handler = (f"trap 'sleep {_HANDLER_DELAY_S}; exit {_GRACEFUL_CODE}' TERM; "
                    "while true; do sleep 1; done")
    stubborn = "trap '' TERM; while true; do sleep 1; done"
    family = ctx.unique_name("sim2real-sigterm-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "graceful", "image": _IMAGE, "essential": True,
             "command": ["bash", "-c", slow_handler], "stopTimeout": 30},
            {"name": "hurried", "image": _IMAGE, "essential": True,
             "command": ["bash", "-c", slow_handler], "stopTimeout": 2},
            {"name": "stubborn", "image": _IMAGE, "essential": True,
             "command": ["bash", "-c", stubborn], "stopTimeout": 5},
        ],
        tags=label,
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_definition(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_definition)

    started = ecs.run_task(
        cluster=cluster,
        taskDefinition=td_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:1], "securityGroups": [group_id],
            "assignPublicIp": "ENABLED"}},
        tags=label,
    )
    assert started["failures"] == [], f"RunTask reported failures: {started['failures']!r}"
    assert len(started["tasks"]) == 1, f"RunTask started {len(started['tasks'])} task(s), not 1"
    arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda a=arn: _stop_quietly(ecs, cluster, a))

    running = _wait_task(ecs, cluster, arn,
                         lambda t: t.get("lastStatus") in ("RUNNING", "STOPPED"), 420, "RUNNING")
    assert running["lastStatus"] == "RUNNING", (
        f"task stopped before it was asked to: {running.get('stoppedReason')!r}"
    )
    states = {c["name"]: c.get("lastStatus") for c in running["containers"]}
    assert states == {"graceful": "RUNNING", "hurried": "RUNNING", "stubborn": "RUNNING"}, (
        f"container states once the task runs: {states!r}"
    )

    ecs.stop_task(cluster=cluster, task=arn, reason=_REASON)
    stopped = _wait_task(ecs, cluster, arn, _stopped_with_codes, 300,
                         "STOPPED with an exit code for every container")

    codes = {c["name"]: c["exitCode"] for c in stopped["containers"]}
    expected = {"graceful": _GRACEFUL_CODE, "hurried": _KILLED_CODE, "stubborn": _KILLED_CODE}
    assert codes == expected, (
        f"exit codes after StopTask were {codes!r}; expected {expected!r}: the same "
        f"{_HANDLER_DELAY_S}-second TERM handler finishes under a 30-second stop timeout and is "
        f"killed under a 2-second one, and the container ignoring SIGTERM is killed"
    )
    assert stopped.get("stopCode") == "UserInitiated", (
        f"stopCode was {stopped.get('stopCode')!r}, expected 'UserInitiated'"
    )
    assert stopped.get("stoppedReason") == _REASON, (
        f"stoppedReason was {stopped.get('stoppedReason')!r}, expected {_REASON!r}"
    )
    assert stopped.get("desiredStatus") == "STOPPED", (
        f"desiredStatus was {stopped.get('desiredStatus')!r} after StopTask"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
