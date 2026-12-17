"""container-exiting-before-restart-attempt-period-is-not-rerun."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-exiting-before-restart-attempt-period-is-not-rerun"
GROUP = "restart-policy"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_PERIOD_S = 60
_EXIT = 7


def _script(run_for_s: int) -> str:
    """A first run marks the shared volume, runs ``run_for_s`` seconds and fails; a rerun exits 0."""
    return (
        "if [ -f /work/marker ]; then exit 0; fi; "
        f"touch /work/marker; sleep {run_for_s}; exit {_EXIT}"
    )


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


def _revision(ecs, family: str, run_for_s: int) -> str:
    return ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        volumes=[{"name": "work"}],
        containerDefinitions=[
            {
                "name": "job",
                "image": _IMAGE,
                "essential": True,
                "command": ["sh", "-c", _script(run_for_s)],
                "mountPoints": [{"sourceVolume": "work", "containerPath": "/work"}],
                "restartPolicy": {"enabled": True, "ignoredExitCodes": [0], "restartAttemptPeriod": _PERIOD_S},
            }
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]


def _drop_revision(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failed:
        raise AssertionError(f"revision delete reported failures: {failed!r}")


def _halt(ecs, cluster: str, task: str) -> None:
    """Stop one task and wait until it is STOPPED, so the cluster can be deleted after it."""
    ecs.stop_task(cluster=cluster, task=task, reason="cleanup")
    limit = time.monotonic() + 150
    while True:
        found = ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"]
        if not found or found[0]["lastStatus"] == "STOPPED":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"task still {found[0]['lastStatus']!r} 150s after StopTask")
        time.sleep(2)


# timing:real-time — cooldown: 60 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-restart-policy.html
@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A container that exits before running restartAttemptPeriod is not rerun, so its task ends on
    the failing exit code, while the same container exiting after the period is rerun to exit 0.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-behav-ecs-early-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    early = _revision(ecs, ctx.unique_name("sim2real-behav-ecs-early-a-"), 5)
    ctx.on_cleanup(lambda arn=early: _drop_revision(ecs, arn))
    late = _revision(ecs, ctx.unique_name("sim2real-behav-ecs-early-b-"), _PERIOD_S + 15)
    ctx.on_cleanup(lambda arn=late: _drop_revision(ecs, arn))

    placement = {
        "awsvpcConfiguration": {
            "subnets": list(net.subnet_ids),
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }
    }
    launched = {}
    for role, td_arn in (("early", early), ("late", late)):
        out = ecs.run_task(
            cluster=cluster,
            taskDefinition=td_arn,
            launchType="FARGATE",
            networkConfiguration=placement,
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        assert out["failures"] == [], f"RunTask ({role}) returned failures {out['failures']!r}"
        task_arn = out["tasks"][0]["taskArn"]
        ctx.on_cleanup(lambda a=task_arn: _halt(ecs, cluster, a))
        launched[role] = task_arn

    wait_s = (ctx.time_left() or 600) - 15
    limit = time.monotonic() + wait_s
    while True:
        now = {t["taskArn"]: t for t in ecs.describe_tasks(cluster=cluster, tasks=list(launched.values()))["tasks"]}
        if all(now.get(a, {}).get("lastStatus") == "STOPPED" for a in launched.values()):
            break
        if time.monotonic() > limit:
            states = {r: now.get(a, {}).get("lastStatus") for r, a in launched.items()}
            raise AssertionError(f"tasks not STOPPED after {wait_s:.0f}s: {states!r}")
        time.sleep(2)

    def _outcome(role: str):
        task = now[launched[role]]
        job = task["containers"][0]
        return task.get("stopCode"), job.get("exitCode"), job.get("reason"), task.get("stoppedReason")

    late_outcome = _outcome("late")
    assert late_outcome[:2] == ("EssentialContainerExited", 0), (
        f"the container exiting {_EXIT} after the {_PERIOD_S}s period must be rerun and end on the "
        f"rerun's exit 0; got (stopCode, exitCode, reason, stoppedReason) {late_outcome!r}"
    )
    early_outcome = _outcome("early")
    assert early_outcome[:2] == ("EssentialContainerExited", _EXIT), (
        f"the container exiting {_EXIT} after 5s, inside the {_PERIOD_S}s period, must not be rerun, "
        f"so its task ends on {_EXIT}; got (stopCode, exitCode, reason, stoppedReason) {early_outcome!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
