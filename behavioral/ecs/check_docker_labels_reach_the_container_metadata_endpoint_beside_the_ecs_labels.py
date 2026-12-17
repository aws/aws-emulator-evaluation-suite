"""docker-labels-reach-the-container-metadata-endpoint-beside-the-ecs-labels."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "docker-labels-reach-the-container-metadata-endpoint-beside-the-ecs-labels"
GROUP = "task-metadata"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest; it ships curl.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAGS = [{"key": "sim2real", "value": CHECK}]
_LABELS = {"org.example.tier": "backend", "org.example.build": "b-7f3a"}

# The container reads its own metadata document (whitespace stripped), cuts out the Labels object
# and exits on the first label that object lacks: 11 and 12 the two docker labels, 13 the family
# label, 14 the revision label, 15 the container-name label; 3 when the endpoint variable is
# unset, 4 when the document is empty, 5 when it has no Labels object.
_SCRIPT = (
    "[ -n \"$ECS_CONTAINER_METADATA_URI_V4\" ] || exit 3; "
    "doc=$(curl -s -m 15 \"$ECS_CONTAINER_METADATA_URI_V4\" | tr -d ' \\t\\r\\n'); "
    "[ -n \"$doc\" ] || exit 4; "
    "case \"$doc\" in *'\"Labels\":{'*) ;; *) exit 5;; esac; "
    "lbl=${doc#*'\"Labels\":{'}; lbl=${lbl%%'}'*}; "
    "has() { case \"$lbl\" in *\"\\\"$1\\\":\\\"$2\\\"\"*) return 0;; esac; return 1; }; "
    "has org.example.tier backend || exit 11; "
    "has org.example.build b-7f3a || exit 12; "
    "has com.amazonaws.ecs.task-definition-family \"$WANT_FAMILY\" || exit 13; "
    "has com.amazonaws.ecs.task-definition-version 1 || exit 14; "
    "has com.amazonaws.ecs.container-name reader || exit 15; "
    "exit 0"
)


def _not_found_ok(undo, *gone: str):
    """Teardown that treats only ``gone`` codes as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _discard(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    bad = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
    if bad:
        raise AssertionError(f"DeleteTaskDefinitions answered failures {bad!r}")


def _stop(ecs, cluster: str, arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=arn, reason="check cleanup")
    stop_by = time.monotonic() + 180
    while True:
        got = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
        if not got or got[0]["lastStatus"] == "STOPPED":
            return
        if time.monotonic() > stop_by:
            raise AssertionError(f"task still {got[0]['lastStatus']!r} 180 s after StopTask")
        time.sleep(2)


def _await_stop(ecs, ctx, cluster: str, arn: str) -> dict:
    """Poll DescribeTasks until the task is STOPPED, bounded by the check's remaining time."""
    _budget_s = max(60.0, (ctx.time_left() or 600) - 60)
    stop_by = time.monotonic() + _budget_s
    while True:
        got = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"]
        if got and got[0]["lastStatus"] == "STOPPED":
            return got[0]
        if time.monotonic() > stop_by:
            raise AssertionError(
                f"task not STOPPED within {_budget_s:.0f} s; last {got[0]['lastStatus'] if got else None!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A container's dockerLabels read back from DescribeTaskDefinition and appear in its own task
    metadata v4 Labels, beside the family, revision and container-name labels ECS adds.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4-fargate.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-behav-ecs-lbl-")
    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(_not_found_ok(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-behav-ecs-lbl-")
    registered = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[
            {
                "name": "reader",
                "image": _IMAGE,
                "essential": True,
                "dockerLabels": dict(_LABELS),
                "environment": [{"name": "WANT_FAMILY", "value": family}],
                "entryPoint": ["sh", "-c"],
                "command": [_SCRIPT],
            }
        ],
        tags=_TAGS,
    )["taskDefinition"]
    td_arn = registered["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: _discard(ecs, a))
    assert registered["revision"] == 1, f"a new family's first revision was {registered['revision']!r}, not 1"

    stored = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]["containerDefinitions"][0]
    assert stored.get("dockerLabels") == _LABELS, (
        f"DescribeTaskDefinition returned dockerLabels {stored.get('dockerLabels')!r}, expected {_LABELS!r}"
    )

    resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=td_arn,
        launchType="FARGATE",
        count=1,
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": list(net.subnet_ids),
                "securityGroups": [net.security_group_id],
                "assignPublicIp": "ENABLED",
            }
        },
        tags=_TAGS,
    )
    assert not resp["failures"] and len(resp["tasks"]) == 1, f"RunTask answered failures {resp['failures']!r}"
    task_arn = resp["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda a=task_arn: _stop(ecs, cluster, a))

    task = _await_stop(ecs, ctx, cluster, task_arn)
    exits = [(c["name"], c.get("exitCode")) for c in task["containers"]]
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"the task stopped with {task.get('stopCode')!r} before its container exited: {exits!r}"
    )
    assert exits == [("reader", 0)], (
        f"the container must find every label in its metadata Labels and exit 0; got {exits!r} "
        f"(11/12 a docker label, 13 family, 14 revision, 15 container-name, 3/4 no metadata, 5 no Labels)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
