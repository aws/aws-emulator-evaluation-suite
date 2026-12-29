"""service-on-an-empty-cluster-reads-active-with-no-task-placed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-on-an-empty-cluster-reads-active-with-no-task-placed"
GROUP = "service-lifecycle"
SERVICES = ["ecs"]

_TAG = [{"key": "sim2real", "value": "service-without-capacity"}]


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


def _remove_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE, so the cluster can go."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotFoundException":
            raise
        return
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _service(ecs, cluster: str, name: str) -> dict:
    found = ecs.describe_services(cluster=cluster, services=[name])
    assert found["failures"] == [], f"DescribeServices reported failures {found['failures']!r}"
    assert len(found["services"]) == 1, f"expected one service, got {len(found['services'])}"
    return found["services"][0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A replica service on a cluster with no container instances is ACTIVE from creation on,
    while it runs and holds no task and its events say why no task could be placed.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-event-messages-list.html
    """
    ecs = ctx.client("ecs")
    cluster = ctx.unique_name("sim2real-nocap-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-nocap-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": "idle",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "memory": 128,
            "essential": True,
            "command": ["sleep", "300"],
        }],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]))
    ctx.on_cleanup(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:task-definition/{re.escape(family)}:\d+",
        td_arn,
    ), "RegisterTaskDefinition answered an ARN outside the task-definition form for the family sent"

    name = ctx.unique_name("sim2real-nocap-svc-")
    created = ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=td_arn, desiredCount=1,
        launchType="EC2", tags=_TAG,
    )["service"]
    ctx.on_cleanup(lambda c=cluster, s=name: _remove_service(ecs, c, s))
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:service/{re.escape(cluster)}/{re.escape(name)}",
        created["serviceArn"],
    ), "CreateService answered a serviceArn outside the service form for the cluster and name sent"
    assert created["status"] == "ACTIVE", f"CreateService answered status {created['status']!r}"
    assert (created["desiredCount"], created["runningCount"], created["pendingCount"]) == (1, 0, 0), (
        "CreateService answered desired/running/pending "
        f"{(created['desiredCount'], created['runningCount'], created['pendingCount'])!r}, expected (1, 0, 0)"
    )

    expected_event = (
        f"(service {name}) was unable to place a task because no container instance met all of its "
        "requirements. The reason for failure is No Container Instances were found in your cluster. "
        "For more information, "
        "see the Troubleshooting section of the Amazon ECS Developer Guide."
    )
    left = ctx.time_left()
    left = 600.0 if left is None else left
    svc = _wait_for(
        lambda: _service(ecs, cluster, name),
        lambda s: any(e["message"] == expected_event for e in s.get("events", [])),
        budget_s=max(30.0, min(240.0, left - 120.0)),
        what="the service event reporting that no task could be placed",
    )
    assert svc["status"] == "ACTIVE", f"after the placement failure the service reads {svc['status']!r}"
    assert (svc["desiredCount"], svc["runningCount"]) == (1, 0), (
        f"desired/running after the placement failure were {(svc['desiredCount'], svc['runningCount'])!r}"
    )

    tasks = []
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, serviceName=name):
        tasks.extend(page["taskArns"])
    assert tasks == [], f"ListTasks for the service on an empty cluster returned {len(tasks)} task(s)"

    listed = _wait_for(
        lambda: [a.rsplit("/", 1)[-1] for page in ecs.get_paginator("list_services").paginate(cluster=cluster)
                 for a in page["serviceArns"]],
        lambda names: names == [name],
        budget_s=60.0,
        what="ListServices on the check's own cluster lists exactly the new service",
    )
    assert listed == [name], f"ListServices on the check's own cluster returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
