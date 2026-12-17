"""create-service-on-deleting-task-definition-revision-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-on-deleting-task-definition-revision-rejected"
GROUP = "task-definition-lifecycle"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_TAGS = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless AWS says it is gone."""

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


def _register(ecs, family: str) -> str:
    out = ecs.register_task_definition(
        family=family,
        containerDefinitions=[{"name": "main", "image": _IMAGE, "memory": 128,
                               "essential": True, "command": ["true"]}],
        tags=_TAGS,
    )
    return out["taskDefinition"]["taskDefinitionArn"]


def _retire_revision(ecs, arn: str) -> None:
    """Deregister then delete one revision; a revision already being deleted is left as it is."""
    status = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
    if status == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
        status = "INACTIVE"
    if status == "INACTIVE":
        ecs.delete_task_definitions(taskDefinitions=[arn])


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Force-delete a service and wait until it reads INACTIVE, so its cluster can go."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + 120
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {found[0]['status']!r} after 120 s of draining")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses a task definition revision that is DELETE_IN_PROGRESS and creates no
    service, while the same family's next revision, numbered past the deleted one, is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/delete-task-definition-v2.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeleteTaskDefinitions.html
    """
    ecs = ctx.client("ecs")
    cluster = ctx.unique_name("sim2real-behav-tdx-")
    family = ctx.unique_name("sim2real-behav-tdxfam-")
    refused_svc = ctx.unique_name("sim2real-behav-tdxno-")
    control_svc = ctx.unique_name("sim2real-behav-tdxok-")

    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    first = _register(ecs, family)
    ctx.on_cleanup(_teardown(lambda arn=first: _retire_revision(ecs, arn), "ClientException"))
    assert first.endswith(f":task-definition/{family}:1"), f"first revision ARN was {first!r}"

    ecs.deregister_task_definition(taskDefinition=first)
    deleted = ecs.delete_task_definitions(taskDefinitions=[first])
    assert deleted["failures"] == [], f"deleting the INACTIVE revision reported {deleted['failures']!r}"
    state = ecs.describe_task_definition(taskDefinition=first)["taskDefinition"]["status"]
    assert state == "DELETE_IN_PROGRESS", f"the deleted revision reads {state!r}"

    ctx.on_cleanup(_teardown(lambda: _drop_service(ecs, cluster, refused_svc),
                             "ServiceNotFoundException"))
    got = _refusal(lambda: ecs.create_service(
        cluster=cluster, serviceName=refused_svc, taskDefinition=first,
        desiredCount=0, launchType="EC2", tags=_TAGS,
    ))
    assert got == ("InvalidParameterException", "TaskDefinition is delete_in_progress"), (
        f"CreateService on a DELETE_IN_PROGRESS revision answered {got!r}")

    absent = ecs.describe_services(cluster=cluster, services=[refused_svc])
    assert absent["services"] == [], f"the refused service exists: {absent['services']!r}"
    assert [f["reason"] for f in absent["failures"]] == ["MISSING"], (
        f"the refused service name should read MISSING; failures were {absent['failures']!r}")

    second = _register(ecs, family)
    ctx.on_cleanup(_teardown(lambda arn=second: _retire_revision(ecs, arn), "ClientException"))
    assert second.endswith(f":task-definition/{family}:2"), (
        f"the revision after a deleted one should be numbered 2; got {second!r}")

    made = ecs.create_service(
        cluster=cluster, serviceName=control_svc, taskDefinition=second,
        desiredCount=0, launchType="EC2", tags=_TAGS,
    )["service"]
    ctx.on_cleanup(_teardown(lambda: _drop_service(ecs, cluster, control_svc),
                             "ServiceNotFoundException"))
    read = ecs.describe_services(cluster=cluster, services=[control_svc])["services"]
    assert [(s["serviceName"], s["status"], s["taskDefinition"]) for s in read] == [
        (control_svc, "ACTIVE", second)], (
        f"the control service on revision 2 read back as {read!r}; create answered {made['status']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
