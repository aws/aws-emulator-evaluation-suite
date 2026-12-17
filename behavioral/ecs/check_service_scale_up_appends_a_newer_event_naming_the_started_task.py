"""service-scale-up-appends-a-newer-event-naming-the-started-task."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-scale-up-appends-a-newer-event-naming-the-started-task"
GROUP = "service-events"
SERVICES = ["ecs"]

# AWS-published base image, pinned by its index digest; `sleep` keeps the one task alive.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "2e4204014461fc46abcd28b6d2bf6e90ede7b4bd43b83d4a43b5bf8a55abc2b2"
)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _until(ctx, read, done, what: str, cap: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` once the wait is spent."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap if left is None else max(15.0, min(cap, left - 20.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"waited for {what}; last read {value!r}")
        time.sleep(2)


def _service(ecs, cluster: str, name: str) -> dict:
    found = ecs.describe_services(cluster=cluster, services=[name])["services"]
    assert len(found) == 1, f"DescribeServices found {len(found)} services named like the one created"
    return found[0]


def _task_ids(ecs, cluster: str, name: str, status: str) -> list[str]:
    pages = ecs.get_paginator("list_tasks").paginate(
        cluster=cluster, serviceName=name, desiredStatus=status
    )
    return sorted(a.rsplit("/", 1)[-1] for p in pages for a in p["taskArns"])


def _drop_service(ctx, ecs, cluster: str, name: str) -> None:
    """Force-delete the service, then wait for INACTIVE and for every task of it to stop."""
    _teardown(lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
              "ServiceNotFoundException")()
    _until(ctx, lambda: ecs.describe_services(cluster=cluster, services=[name])["services"],
           lambda s: not s or s[0]["status"] == "INACTIVE", "the service to read INACTIVE", 240.0)
    _until(ctx, lambda: _task_ids(ecs, cluster, name, "RUNNING"), lambda ids: ids == [],
           "the service's tasks to stop", 240.0)
    arns = ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
    if arns:
        _until(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
               lambda ts: all(t["lastStatus"] == "STOPPED" for t in ts),
               "stopped tasks to reach STOPPED", 240.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Scaling an idle Fargate service to one task appends a service event with a fresh id, a
    createdAt later than every earlier event's, and the message naming the started task.
    """
    ecs = ctx.client("ecs")
    net = ctx.network()
    cluster = ctx.unique_name("sim2real-evscale-")
    tag = [{"key": "sim2real", "value": CHECK}]

    ecs.create_cluster(clusterName=cluster, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=cluster, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "900"]}],
        tags=tag,
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_revision() -> None:
        _teardown(lambda: ecs.deregister_task_definition(taskDefinition=td), "ClientException")()
        ecs.delete_task_definitions(taskDefinitions=[td])

    ctx.on_cleanup(_drop_revision)

    name = f"{cluster}-svc"
    ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=td, desiredCount=0,
        launchType="FARGATE", tags=tag,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids[:2]), "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
    )
    ctx.on_cleanup(lambda: _drop_service(ctx, ecs, cluster, name))

    idle = _until(ctx, lambda: _service(ecs, cluster, name),
                  lambda s: [d.get("rolloutState") for d in s["deployments"]] == ["COMPLETED"],
                  "the idle service's deployment to complete")
    before = idle["events"]
    earlier_ids = {e["id"] for e in before}
    assert before, "the idle service's completed deployment recorded no service event"
    newest_before = max(e["createdAt"] for e in before)

    ecs.update_service(cluster=cluster, service=name, desiredCount=1)
    task_ids = _until(ctx, lambda: _task_ids(ecs, cluster, name, "RUNNING"), lambda ids: len(ids) == 1,
                      "the scaled service to own one task")
    expected = f"(service {name}) has started 1 tasks: (task {task_ids[0]})."
    after = _until(ctx, lambda: _service(ecs, cluster, name)["events"],
                   lambda evs: any(e["message"] == expected for e in evs),
                   "a service event naming the started task")

    started = [e for e in after if e["message"] == expected]
    assert len(started) == 1, f"{len(started)} events name the started task, expected exactly one"
    event = started[0]
    assert _UUID.fullmatch(event["id"]) and event["id"] not in earlier_ids, (
        f"the start event's id is not a fresh UUID: fresh={event['id'] not in earlier_ids}"
    )
    assert event["createdAt"] > newest_before, (
        f"the start event's createdAt {event['createdAt']!r} is not after the newest earlier "
        f"event's {newest_before!r}"
    )
    assert {e["id"] for e in before} <= {e["id"] for e in after}, (
        "events recorded before the scale-up are missing from the later read"
    )
    names = [e["message"] for e in after if "has started" in e["message"]]
    assert names == [expected], f"start events after one scale-up: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
