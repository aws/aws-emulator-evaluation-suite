"""container-restart-policy-reruns-an-exited-container-inside-its-task."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-restart-policy-reruns-an-exited-container-inside-its-task"
GROUP = "restart-policy"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PERIOD_S = 60
_FAILING_EXIT = 3
# First run: leave a marker in the task's scratch volume, outlive the restart period, fail.
# A rerun of the same container in the same task finds the marker and exits 0.
_SCRIPT = (
    "if [ -f /scratch/first-run ]; then exit 0; fi; "
    f"touch /scratch/first-run; sleep {_PERIOD_S + 15}; exit {_FAILING_EXIT}"
)
_TAG = [{"key": "sim2real", "value": CHECK}]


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


def _register(ecs, family: str, ignored: list[int]) -> str:
    td = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        volumes=[{"name": "scratch"}],
        containerDefinitions=[
            {
                "name": "worker",
                "image": _IMAGE,
                "essential": True,
                "command": ["sh", "-c", _SCRIPT],
                "mountPoints": [{"sourceVolume": "scratch", "containerPath": "/scratch"}],
                "restartPolicy": {
                    "enabled": True,
                    "ignoredExitCodes": ignored,
                    "restartAttemptPeriod": _PERIOD_S,
                },
            }
        ],
        tags=_TAG,
    )["taskDefinition"]
    return td["taskDefinitionArn"]


def _retire(ecs, arn: str) -> None:
    """Deregister then delete one revision; a delete the service reports as failed raises."""
    ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions reported failures: {failures!r}")


def _stop_and_wait(ecs, cluster: str, task: str) -> None:
    ecs.stop_task(cluster=cluster, task=task, reason="cleanup")
    deadline = time.monotonic() + 150
    while True:
        tasks = ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"]
        if not tasks or tasks[0]["lastStatus"] == "STOPPED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {tasks[0]['lastStatus']!r} after stop; cluster not deletable")
        time.sleep(2)


def _wait_stopped(ecs, ctx, cluster: str, arns: dict[str, str]) -> dict:
    """Poll until every task is STOPPED, inside the check's own remaining budget."""
    budget_s = (ctx.time_left() or 600) - 15
    deadline = time.monotonic() + budget_s
    while True:
        tasks = {t["taskArn"]: t for t in ecs.describe_tasks(cluster=cluster, tasks=list(arns.values()))["tasks"]}
        if len(tasks) == len(arns) and all(t["lastStatus"] == "STOPPED" for t in tasks.values()):
            return tasks
        if time.monotonic() > deadline:
            seen = {label: tasks.get(a, {}).get("lastStatus") for label, a in arns.items()}
            raise AssertionError(f"tasks did not all reach STOPPED within {budget_s:.0f}s: {seen!r}")
        time.sleep(2)


# timing:real-time — cooldown: 60 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-restart-policy.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A container that ran past restartAttemptPeriod and exited with a code not ignored is rerun in
    the same task, so the task ends on the rerun's exit 0; a twin ignoring that code ends on it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-restart-policy.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-behav-ecs-rst-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    restarting = _register(ecs, ctx.unique_name("sim2real-behav-ecs-rst-on-"), [0])
    ctx.on_cleanup(lambda arn=restarting: _retire(ecs, arn))
    ignoring = _register(ecs, ctx.unique_name("sim2real-behav-ecs-rst-ign-"), [0, _FAILING_EXIT])
    ctx.on_cleanup(lambda arn=ignoring: _retire(ecs, arn))

    awsvpc = {
        "awsvpcConfiguration": {
            "subnets": list(net.subnet_ids),
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }
    }
    task_of = {}
    for label, td_arn in (("restarting", restarting), ("ignoring", ignoring)):
        resp = ecs.run_task(
            cluster=cluster,
            taskDefinition=td_arn,
            launchType="FARGATE",
            count=1,
            networkConfiguration=awsvpc,
            tags=_TAG,
        )
        assert not resp["failures"], f"RunTask for the {label} task reported {resp['failures']!r}"
        arn = resp["tasks"][0]["taskArn"]
        ctx.on_cleanup(lambda a=arn: _stop_and_wait(ecs, cluster, a))
        task_of[label] = arn

    stopped = _wait_stopped(ecs, ctx, cluster, task_of)
    summary = {
        label: (
            stopped[arn].get("stopCode"),
            stopped[arn].get("stoppedReason"),
            [(c["name"], c.get("exitCode"), c.get("reason")) for c in stopped[arn]["containers"]],
        )
        for label, arn in task_of.items()
    }

    for label, arn in task_of.items():
        task = stopped[arn]
        assert task.get("stopCode") == "EssentialContainerExited", (
            f"the {label} task stopped for {task.get('stopCode')!r}, not its container exiting: {summary!r}"
        )
        assert [c["name"] for c in task["containers"]] == ["worker"], (
            f"the {label} task holds containers {summary[label][2]!r}, expected only 'worker'"
        )

    ignored_exit = stopped[task_of["ignoring"]]["containers"][0].get("exitCode")
    assert ignored_exit == _FAILING_EXIT, (
        f"a container whose exit code is ignored must end the task on it ({_FAILING_EXIT}); "
        f"got {ignored_exit!r}: {summary['ignoring']!r}"
    )
    rerun_exit = stopped[task_of["restarting"]]["containers"][0].get("exitCode")
    assert rerun_exit == 0, (
        f"a container exiting {_FAILING_EXIT} after {_PERIOD_S}s must be rerun in place and the rerun "
        f"(which finds its first run's marker) exit 0; got {rerun_exit!r}: {summary['restarting']!r}"
    )

    # The listing converges on the stopped tasks; poll until it names both.
    deadline = time.monotonic() + 60
    while True:
        listed = {
            a
            for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus="STOPPED")
            for a in page["taskArns"]
        }
        if listed >= set(task_of.values()) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == set(task_of.values()), (
        f"the cluster's stopped tasks are {len(listed)} ARN(s), expected exactly the two launched: "
        f"a rerun replaces the container, never the task"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
