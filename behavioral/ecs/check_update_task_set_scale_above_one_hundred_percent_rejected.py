"""update-task-set-scale-above-one-hundred-percent-rejected."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-task-set-scale-above-one-hundred-percent-rejected"
GROUP = "task-sets"
SERVICES = ["ecs"]

# An AWS-published base image pinned by digest; the cluster has no instances, so nothing runs it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_DESIRED = 4
_EXPECTED_MESSAGE = "TaskSet Scale value for percent can not be greater than 100.0"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _task_set(ecs, cluster: str, service: str, task_set_id: str) -> dict:
    found = ecs.describe_task_sets(cluster=cluster, service=service, taskSets=[task_set_id])
    sets = found["taskSets"]
    assert len(sets) == 1, f"DescribeTaskSets returned {len(sets)} task set(s) for one id"
    return sets[0]


def _until_computed(ecs, cluster, service, task_set_id, want: int, budget_s: float = 120) -> dict:
    """Poll until the task set's computedDesiredCount is ``want``; raise with the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        ts = _task_set(ecs, cluster, service, task_set_id)
        if ts.get("computedDesiredCount") == want:
            return ts
        if time.monotonic() > deadline:
            raise AssertionError(
                f"computedDesiredCount stayed {ts.get('computedDesiredCount')!r}, expected {want} "
                f"for scale {ts.get('scale')!r} of desiredCount {_DESIRED}"
            )
        time.sleep(2)


def _delete_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it is INACTIVE, so the cluster can go."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 240
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {found[0]['status']!r} after 240s of deletion")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A task set's scale is a percentage of 0-100: 101 is refused and leaves the stored scale and
    its rounded-up computedDesiredCount as they were, while 60 and 100 are applied.
    """
    ecs = ctx.client("ecs")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-tsscale-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-tsscale-td-"),
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "memory": 64, "command": ["sleep", "600"]}],
        tags=label,
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_definition(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_definition)

    service = ctx.unique_name("sim2real-tsscale-svc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        desiredCount=_DESIRED,
        deploymentController={"type": "EXTERNAL"},
        tags=label,
    )
    ctx.on_cleanup(lambda s=service: _delete_service(ecs, cluster, s))

    created = ecs.create_task_set(
        cluster=cluster,
        service=service,
        taskDefinition=td_arn,
        launchType="EC2",
        scale={"value": 50.0, "unit": "PERCENT"},
        tags=label,
    )["taskSet"]
    task_set_id = created["id"]
    ctx.on_cleanup(_teardown(
        lambda t=task_set_id: ecs.delete_task_set(cluster=cluster, service=service,
                                                  taskSet=t, force=True),
        "TaskSetNotFoundException", "ServiceNotFoundException"))
    _until_computed(ecs, cluster, service, task_set_id, math.ceil(_DESIRED * 0.5))

    ecs.update_task_set(cluster=cluster, service=service, taskSet=task_set_id,
                        scale={"value": 60.0, "unit": "PERCENT"})
    _until_computed(ecs, cluster, service, task_set_id, math.ceil(_DESIRED * 0.6))

    got = _refusal(lambda: ecs.update_task_set(
        cluster=cluster, service=service, taskSet=task_set_id,
        scale={"value": 101.0, "unit": "PERCENT"}))
    assert got == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"a scale of 101 percent was refused with {got!r}"
    )

    after = _task_set(ecs, cluster, service, task_set_id)
    assert after["scale"] == {"value": 60.0, "unit": "PERCENT"}, (
        f"the refused update changed the stored scale to {after['scale']!r}"
    )
    assert after.get("computedDesiredCount") == math.ceil(_DESIRED * 0.6), (
        f"computedDesiredCount moved to {after.get('computedDesiredCount')!r} after the refusal"
    )

    ecs.update_task_set(cluster=cluster, service=service, taskSet=task_set_id,
                        scale={"value": 100.0, "unit": "PERCENT"})
    full = _until_computed(ecs, cluster, service, task_set_id, _DESIRED)
    assert full["scale"] == {"value": 100.0, "unit": "PERCENT"}, (
        f"a scale of 100 percent was stored as {full['scale']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
