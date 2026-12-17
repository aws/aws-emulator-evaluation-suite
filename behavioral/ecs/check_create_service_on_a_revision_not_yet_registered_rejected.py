"""create-service-on-a-revision-not-yet-registered-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-service-on-a-revision-not-yet-registered-rejected"
GROUP = "service"
SERVICES = ["ecs"]

# AWS-published base image, pinned by its index digest; no task is ever placed here.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "2e4204014461fc46abcd28b6d2bf6e90ede7b4bd43b83d4a43b5bf8a55abc2b2"
)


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _register(ecs, family: str, tag: list) -> dict:
    """One EC2 bridge-mode revision of ``family``; a service on it needs no network."""
    return ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[
            {"name": "idle", "image": _IMAGE, "memory": 64, "essential": True,
             "command": ["sleep", "300"]}
        ],
        tags=tag,
    )["taskDefinition"]


def _drop_revision(ecs, arn: str) -> None:
    """Deregister a revision, then delete it, so it neither lists ACTIVE nor INACTIVE."""
    _teardown(lambda: ecs.deregister_task_definition(taskDefinition=arn), "ClientException")()
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _drop_service(ctx, ecs, cluster: str, name: str) -> None:
    """Force-delete a service and wait until it reads INACTIVE, so its cluster can go."""
    _teardown(
        lambda: ecs.delete_service(cluster=cluster, service=name, force=True),
        "ServiceNotFoundException",
    )()
    left = ctx.time_left()
    stop = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 10.0)))
    while True:
        found = ecs.describe_services(cluster=cluster, services=[name])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > stop:
            raise AssertionError(f"service still {found[0]['status']!r} after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateService refuses the next revision of a family until RegisterTaskDefinition creates
    it, creating no service; the identical call then succeeds and runs exactly that revision.
    """
    ecs = ctx.client("ecs")
    cluster = ctx.unique_name("sim2real-nextrev-")
    family = f"{cluster}-fam"
    tag = [{"key": "sim2real", "value": CHECK}]

    ecs.create_cluster(clusterName=cluster, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    first = _register(ecs, family, tag)
    ctx.on_cleanup(lambda a=first["taskDefinitionArn"]: _drop_revision(ecs, a))
    rev = first["revision"]

    control = f"{cluster}-control"
    made = ecs.create_service(
        cluster=cluster, serviceName=control, taskDefinition=f"{family}:{rev}",
        desiredCount=0, launchType="EC2", tags=tag,
    )["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, ecs, cluster, control))
    assert made["taskDefinition"] == first["taskDefinitionArn"], (
        f"the control service runs {made['taskDefinition']!r}, not the registered revision {rev}"
    )

    pending = f"{cluster}-next"
    request = dict(
        cluster=cluster, serviceName=pending, taskDefinition=f"{family}:{rev + 1}",
        desiredCount=0, launchType="EC2", tags=tag,
    )
    got = _refusal(lambda: ecs.create_service(**request))
    assert got == ("ClientException", "TaskDefinition not found."), (
        f"revision {rev + 1}, not yet registered, was refused with {got!r}"
    )
    after = ecs.describe_services(cluster=cluster, services=[pending])
    reasons = [(f["arn"].rsplit("/", 1)[-1], f["reason"]) for f in after["failures"]]
    assert (after["services"], reasons) == ([], [(pending, "MISSING")]), (
        f"the refused service reads {after['services']!r} with failures {reasons!r}, expected MISSING"
    )

    second = _register(ecs, family, tag)
    ctx.on_cleanup(lambda a=second["taskDefinitionArn"]: _drop_revision(ecs, a))
    assert second["revision"] == rev + 1, (
        f"the next registration got revision {second['revision']!r}, expected {rev + 1}"
    )

    created = ecs.create_service(**request)["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, ecs, cluster, pending))
    assert created["taskDefinition"] == second["taskDefinitionArn"], (
        f"the retried service runs {created['taskDefinition']!r}, not revision {rev + 1}"
    )
    read = ecs.describe_services(cluster=cluster, services=[pending])["services"]
    assert [(s["serviceName"], s["status"], s["taskDefinition"]) for s in read] == [
        (pending, "ACTIVE", second["taskDefinitionArn"])
    ], f"DescribeServices read {read!r} after the retried create"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
