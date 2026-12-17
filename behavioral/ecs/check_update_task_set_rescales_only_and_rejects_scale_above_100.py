"""update-task-set-rescales-only-and-rejects-scale-above-100."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-set-rescales-only-and-rejects-scale-above-100"
GROUP = "task-sets"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux:2023"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_DESIRED = 4
# Attributes a rescale may move: the scale, the counts derived from it and its timestamps and
# stability state; every other attribute the task set reports must stay as it was.
_MOVING = frozenset({"scale", "computedDesiredCount", "pendingCount", "runningCount", "updatedAt",
                     "stabilityStatus", "stabilityStatusAt"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_service(ecs, cluster: str, name: str) -> None:
    """Force-delete the service and wait until DescribeServices reports it INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        got = ecs.describe_services(cluster=cluster, services=[name])["services"]
        if not got or got[0]["status"] == "INACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"service {name!r} did not reach INACTIVE within 240 s")


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _task_set(ecs, cluster: str, service: str, ts_id: str) -> dict:
    sets = ecs.describe_task_sets(cluster=cluster, service=service, taskSets=[ts_id])
    assert sets["failures"] == [], f"DescribeTaskSets failed for the task set: {sets['failures']!r}"
    assert len(sets["taskSets"]) == 1, f"expected one task set, got {len(sets['taskSets'])}"
    return sets["taskSets"][0]


def _settle(ecs, cluster: str, service: str, ts_id: str, scale: float) -> dict:
    """Poll the task set until its scale and computed desired count reflect ``scale``."""
    want = math.ceil(_DESIRED * scale / 100)
    deadline = time.monotonic() + 120
    while True:
        got = _task_set(ecs, cluster, service, ts_id)
        if got["scale"]["value"] == scale and got["computedDesiredCount"] == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after scale {scale}, task set shows scale {got['scale']!r} and "
                f"computedDesiredCount {got['computedDesiredCount']!r}; expected {want}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateTaskSet changes only a task set's scale: the computed desired count follows it, rounded
    up, while every other attribute stays; a scale above 100 percent is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateTaskSet.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Scale.html
    """
    ecs = ctx.client("ecs")
    tag = [{"key": "sim2real", "value": CHECK}]
    cluster = ctx.unique_name("sim2real-tsscale-")
    service = ctx.unique_name("sim2real-tsscale-svc-")
    external_id = ctx.unique_name("sim2real-tsscale-ext-")

    ecs.create_cluster(clusterName=cluster, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-tsscale-td-"),
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[
            {"name": "app", "image": _IMAGE, "memory": 64, "essential": True,
             "command": ["sleep", "60"]}
        ],
        tags=tag,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td: _drop_task_definition(ecs, a))

    ecs.create_service(
        cluster=cluster, serviceName=service, desiredCount=_DESIRED,
        deploymentController={"type": "EXTERNAL"}, tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    made = ecs.create_task_set(
        cluster=cluster, service=service, taskDefinition=td, launchType="EC2",
        externalId=external_id, scale={"value": 100.0, "unit": "PERCENT"}, tags=tag,
    )["taskSet"]
    ts_id = made["id"]
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_task_set(cluster=cluster, service=service, taskSet=ts_id, force=True),
        "TaskSetNotFoundException", "ServiceNotFoundException", "ClusterNotFoundException",
    ))
    before = _settle(ecs, cluster, service, ts_id, 100.0)
    assert before["externalId"] == external_id, f"externalId read back as {before['externalId']!r}"

    updated = ecs.update_task_set(
        cluster=cluster, service=service, taskSet=ts_id, scale={"value": 30.0, "unit": "PERCENT"}
    )["taskSet"]
    assert updated["scale"] == {"value": 30.0, "unit": "PERCENT"}, (
        f"UpdateTaskSet returned scale {updated['scale']!r}, expected 30 PERCENT"
    )
    after = _settle(ecs, cluster, service, ts_id, 30.0)
    assert after["computedDesiredCount"] == 2, (
        f"30% of {_DESIRED} must round up to 2 tasks, got {after['computedDesiredCount']!r}"
    )
    assert {"id", "taskDefinition", "launchType", "externalId", "status"} <= set(before), (
        f"the task set lacks an attribute it was created with: {sorted(before)!r}"
    )
    changed = {
        k: (before.get(k), after.get(k))
        for k in (set(before) | set(after)) - _MOVING
        if before.get(k) != after.get(k)
    }
    assert changed == {}, f"a rescale changed attributes other than scale: {changed!r}"

    got = _refusal(lambda: ecs.update_task_set(
        cluster=cluster, service=service, taskSet=ts_id, scale={"value": 101.0, "unit": "PERCENT"}
    ))
    assert got == ("InvalidParameterException", "TaskSet Scale value for percent can not be greater than 100.0"), (
        f"a scale of 101 percent gave {got!r}"
    )
    held = _task_set(ecs, cluster, service, ts_id)
    assert (held["scale"]["value"], held["computedDesiredCount"]) == (30.0, 2), (
        f"the refused rescale changed the task set to scale {held['scale']!r}, "
        f"count {held['computedDesiredCount']!r}"
    )

    ecs.update_task_set(
        cluster=cluster, service=service, taskSet=ts_id, scale={"value": 100.0, "unit": "PERCENT"}
    )
    full = _settle(ecs, cluster, service, ts_id, 100.0)
    assert full["computedDesiredCount"] == _DESIRED, (
        f"scale 100 must compute the full desired count {_DESIRED}, got {full['computedDesiredCount']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
