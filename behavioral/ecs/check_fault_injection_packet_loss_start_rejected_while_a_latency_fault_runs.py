"""fault-injection-packet-loss-start-rejected-while-a-latency-fault-runs."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fault-injection-packet-loss-start-rejected-while-a-latency-fault-runs"
GROUP = "fault-injection"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest; it ships curl.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_MARK = [{"key": "sim2real", "value": CHECK}]
_SOURCES = '["198.51.100.0/24"]'
_DELAY = '{"DelayMilliseconds":80,"JitterMilliseconds":5,"Sources":' + _SOURCES + "}"
_LOSS = '{"LossPercent":5,"Sources":' + _SOURCES + "}"

# `expect <n> <status> <regex> <path> <json>` POSTs to the agent's fault API and exits
# 10*n + a digit for the status it got (0=200 1=400 2=404 3=409 4=429 5=500 6=none 7=other)
# when that differs, or 10*n + 8 when the body does not match. The endpoints admit one request
# per 5 s per container, so each call is followed by 6 s.
_SCRIPT = (
    "[ -n \"$ECS_AGENT_URI\" ] || exit 3; "
    "expect() { "
    "code=$(curl -s -m 15 -o /tmp/out -w '%{http_code}' -X POST -H 'Content-Type: application/json' "
    "--data \"$5\" \"$ECS_AGENT_URI/fault/v1/$4\"); "
    "if [ \"$code\" != \"$2\" ]; then "
    "case $code in 200) g=0;; 400) g=1;; 404) g=2;; 409) g=3;; 429) g=4;; 500) g=5;; 000) g=6;; *) g=7;; esac; "
    "exit $(($1*10+g)); fi; "
    "grep -Eq \"$3\" /tmp/out || exit $(($1*10+8)); sleep 6; }; "
    f"expect 1 200 '\"Status\": ?\"running\"' network-latency/start '{_DELAY}'; "
    f"expect 2 409 '\"Error\": ?\"' network-packet-loss/start '{_LOSS}'; "
    "expect 3 200 '\"Status\": ?\"not-running\"' network-packet-loss/status '{}'; "
    "expect 4 200 '\"Status\": ?\"stopped\"' network-latency/stop '{}'; "
    f"expect 5 200 '\"Status\": ?\"running\"' network-packet-loss/start '{_LOSS}'; "
    "expect 6 200 '\"Status\": ?\"running\"' network-packet-loss/status '{}'; "
    "expect 7 200 '\"Status\": ?\"stopped\"' network-packet-loss/stop '{}'; "
    "exit 0"
)


def _swallow_gone(undo, *gone: str):
    """Cleanup wrapper: the named not-found codes mean already deleted, anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _retire_revision(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    problems = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
    if problems:
        raise AssertionError(f"DeleteTaskDefinitions answered failures {problems!r}")


def _stop_task(ecs, cluster: str, arn: str) -> None:
    """StopTask, then poll to STOPPED so the cluster delete registered before it can succeed."""
    ecs.stop_task(cluster=cluster, task=arn, reason="check cleanup")
    end = time.monotonic() + 180
    while True:
        rows = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
        if not rows or rows[0]["lastStatus"] == "STOPPED":
            return
        if time.monotonic() > end:
            raise AssertionError(f"task still {rows[0]['lastStatus']!r} 180 s after StopTask")
        time.sleep(2)


def _stopped(ecs, ctx, cluster: str, arn: str) -> dict:
    """The task once STOPPED, polled within the time the check has left."""
    _budget_s = max(60.0, (ctx.time_left() or 600) - 60)
    end = time.monotonic() + _budget_s
    while True:
        rows = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
        if rows and rows[0]["lastStatus"] == "STOPPED":
            return rows[0]
        if time.monotonic() > end:
            last = rows[0]["lastStatus"] if rows else None
            raise AssertionError(f"task not STOPPED within {_budget_s:.0f} s; last status {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A packet-loss fault start is refused with 409 while a latency fault runs and leaves no fault;
    once the latency fault stops, the identical start runs, reads running and stops.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fault-injection-endpoints.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-behav-ecs-fic-")
    ecs.create_cluster(clusterName=cluster, tags=_MARK)
    ctx.on_cleanup(_swallow_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-behav-ecs-fic-"),
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        enableFaultInjection=True,
        containerDefinitions=[
            {
                "name": "faults",
                "image": _IMAGE,
                "essential": True,
                "entryPoint": ["sh", "-c"],
                "command": [_SCRIPT],
            }
        ],
        tags=_MARK,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td: _retire_revision(ecs, a))

    resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=td,
        launchType="FARGATE",
        count=1,
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": list(net.subnet_ids),
                "securityGroups": [net.security_group_id],
                "assignPublicIp": "ENABLED",
            }
        },
        tags=_MARK,
    )
    assert not resp["failures"] and len(resp["tasks"]) == 1, f"RunTask answered failures {resp['failures']!r}"
    task_arn = resp["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda a=task_arn: _stop_task(ecs, cluster, a))

    task = _stopped(ecs, ctx, cluster, task_arn)
    containers = [(c["name"], c.get("exitCode")) for c in task["containers"]]
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"the task stopped with {task.get('stopCode')!r} before its container exited: {containers!r}"
    )
    assert containers == [("faults", 0)], (
        f"expected the fault walk to exit 0; got {containers!r}. Exit 10*n+d marks the step n that "
        f"failed: 1 latency start, 2 packet-loss start refused 409, 3 packet-loss reads not-running, "
        f"4 latency stop, 5 packet-loss start, 6 reads running, 7 stop; d is the status digit "
        f"(0=200 1=400 2=404 3=409 4=429 5=500 6=none 7=other) or 8 for a body mismatch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
