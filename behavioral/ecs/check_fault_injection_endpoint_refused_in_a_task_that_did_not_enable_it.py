"""fault-injection-endpoint-refused-in-a-task-that-did-not-enable-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fault-injection-endpoint-refused-in-a-task-that-did-not-enable-it"
GROUP = "fault-injection"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest; it ships curl.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_LABEL = [{"key": "sim2real", "value": CHECK}]

# Shared shell: `call <path> <json>` POSTs to the agent's fault API and leaves the HTTP status in
# $C and the body in $B; `digit` folds a status into one decimal digit for the exit code.
_SH_LIB = (
    "call() { C=$(curl -s -m 15 -o /tmp/b -w '%{http_code}' -X POST "
    "-H 'Content-Type: application/json' --data \"$2\" \"$ECS_AGENT_URI/fault/v1/$1\"); "
    "B=$(cat /tmp/b 2>/dev/null); }; "
    "digit() { case $C in 200) d=0;; 400) d=1;; 404) d=2;; 409) d=3;; 429) d=4;; 500) d=5;; "
    "000) d=6;; *) d=7;; esac; }; "
    "[ -n \"$ECS_AGENT_URI\" ] || exit 3; "
)
_LATENCY = '{"DelayMilliseconds":100,"JitterMilliseconds":10,"Sources":["192.0.2.0/24"]}'

# A task that enabled fault injection walks one latency fault through its documented states.
# Step n failing exits 10*n + the status digit, or 10*n + 8 when a 200 carries the wrong Status;
# the endpoints admit one request per 5 s per container, so calls are spaced 6 s apart.
_ENABLED_SCRIPT = _SH_LIB + (
    "step() { n=$1; want=$2; call \"$3\" \"$4\"; digit; "
    "[ \"$d\" = 0 ] || exit $((10*n+d)); "
    "echo \"$B\" | grep -Eq \"\\\"Status\\\": ?\\\"$want\\\"\" || exit $((10*n+8)); sleep 6; }; "
    "step 1 not-running network-latency/status '{}'; "
    f"step 2 running network-latency/start '{_LATENCY}'; "
    "step 3 running network-latency/status '{}'; "
    "step 4 stopped network-latency/stop '{}'; "
    "step 5 not-running network-latency/status '{}'; "
    "exit 0"
)
# A task that left fault injection off asks once; 100 is added when the body is the documented
# {"Error": ...} shape, so 101 reads as "400 Bad Request carrying an Error member".
_DISABLED_SCRIPT = _SH_LIB + (
    "call network-latency/status '{}'; digit; "
    "e=$((100+d)); echo \"$B\" | grep -q '\"Error\"' || e=$((50+d)); exit $e"
)


def _ignoring(undo, *gone: str):
    """Run ``undo`` in cleanup; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _task_definition(ecs, family: str, script: str, fault: bool) -> str:
    resp = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        enableFaultInjection=fault,
        containerDefinitions=[
            {
                "name": "prober",
                "image": _IMAGE,
                "essential": True,
                "entryPoint": ["sh", "-c"],
                "command": [script],
            }
        ],
        tags=_LABEL,
    )
    return resp["taskDefinition"]["taskDefinitionArn"]


def _drop_revision(ecs, arn: str) -> None:
    """Deregister the revision, then delete it; a reported failure raises."""
    ecs.deregister_task_definition(taskDefinition=arn)
    failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
    if failed:
        raise AssertionError(f"deleting the task definition reported {failed!r}")


def _halt(ecs, cluster: str, arn: str) -> None:
    """Stop the task and poll until it is STOPPED, so the cluster can be deleted after it."""
    ecs.stop_task(cluster=cluster, task=arn, reason="check cleanup")
    limit = time.monotonic() + 180
    while True:
        found = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
        if not found or found[0]["lastStatus"] == "STOPPED":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"task still {found[0]['lastStatus']!r} 180 s after StopTask")
        time.sleep(2)


def _until_stopped(ecs, ctx, cluster: str, launched: dict[str, str]) -> dict[str, dict]:
    """Every launched task once STOPPED, keyed by label; polled inside the check's own budget."""
    _budget_s = max(60.0, (ctx.time_left() or 600) - 60)
    limit = time.monotonic() + _budget_s
    while True:
        found = {t["taskArn"]: t for t in ecs.describe_tasks(cluster=cluster, tasks=list(launched.values()))["tasks"]}
        if all(found.get(a, {}).get("lastStatus") == "STOPPED" for a in launched.values()):
            return {label: found[a] for label, a in launched.items()}
        if time.monotonic() > limit:
            states = {label: found.get(a, {}).get("lastStatus") for label, a in launched.items()}
            raise AssertionError(f"tasks not STOPPED within {_budget_s:.0f} s: {states!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The agent's fault endpoints answer 400 with an Error body to a task without
    enableFaultInjection, while an enabled twin starts, reads and stops a latency fault.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fault-injection-endpoints.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-behav-ecs-fi-")
    ecs.create_cluster(clusterName=cluster, tags=_LABEL)
    ctx.on_cleanup(_ignoring(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    enabled_td = _task_definition(ecs, ctx.unique_name("sim2real-behav-ecs-fi-on-"), _ENABLED_SCRIPT, True)
    ctx.on_cleanup(lambda a=enabled_td: _drop_revision(ecs, a))
    disabled_td = _task_definition(ecs, ctx.unique_name("sim2real-behav-ecs-fi-off-"), _DISABLED_SCRIPT, False)
    ctx.on_cleanup(lambda a=disabled_td: _drop_revision(ecs, a))

    flags = {
        "enabled": ecs.describe_task_definition(taskDefinition=enabled_td)["taskDefinition"].get("enableFaultInjection"),
        "disabled": ecs.describe_task_definition(taskDefinition=disabled_td)["taskDefinition"].get("enableFaultInjection"),
    }
    assert flags == {"enabled": True, "disabled": False}, (
        f"the two revisions read back enableFaultInjection as {flags!r}, expected True and False"
    )

    vpc = {
        "awsvpcConfiguration": {
            "subnets": list(net.subnet_ids),
            "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED",
        }
    }
    launched: dict[str, str] = {}
    for label, td in (("enabled", enabled_td), ("disabled", disabled_td)):
        resp = ecs.run_task(
            cluster=cluster, taskDefinition=td, launchType="FARGATE", platformVersion="LATEST",
            count=1, networkConfiguration=vpc, tags=_LABEL,
        )
        assert not resp["failures"] and len(resp["tasks"]) == 1, (
            f"RunTask for the {label} task answered failures {resp['failures']!r}"
        )
        arn = resp["tasks"][0]["taskArn"]
        ctx.on_cleanup(lambda a=arn: _halt(ecs, cluster, a))
        launched[label] = arn

    done = _until_stopped(ecs, ctx, cluster, launched)
    seen = {
        label: (t.get("stopCode"), [(c["name"], c.get("exitCode")) for c in t["containers"]])
        for label, t in done.items()
    }
    for label, task in done.items():
        assert task.get("stopCode") == "EssentialContainerExited", (
            f"the {label} task stopped with {task.get('stopCode')!r} before its prober exited: {seen!r}"
        )

    enabled_exit = done["enabled"]["containers"][0].get("exitCode")
    assert enabled_exit == 0, (
        f"with enableFaultInjection the latency fault must read not-running, start running, read "
        f"running, stop stopped and read not-running again; the prober exited {enabled_exit!r} "
        f"(10*step + status digit 0=200 1=400 2=404 3=409 4=429 5=500 6=none 7=other, 8=wrong Status)"
    )
    disabled_exit = done["disabled"]["containers"][0].get("exitCode")
    assert disabled_exit == 101, (
        f"without enableFaultInjection the status endpoint must answer 400 with an Error body "
        f"(exit 101); the prober exited {disabled_exit!r} (100+digit with an Error body, 50+digit "
        f"without one; 3 means ECS_AGENT_URI was unset)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
