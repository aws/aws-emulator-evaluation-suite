"""cluster-capacity-provider-replacement-drops-fargate-spot-from-strategies."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-capacity-provider-replacement-drops-fargate-spot-from-strategies"
GROUP = "cluster-lifecycle"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-cp-replace"}]
_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"
_LAUNCH_TYPE = ("InvalidParameterException", "Task definition does not support launch_type FARGATE.")
_NOT_ASSOCIATED = (
    "InvalidParameterException",
    "The specified capacity provider strategy cannot contain a capacity provider that is not "
    "associated with the cluster. Associate the capacity provider with the cluster or specify a "
    "valid capacity provider and try again.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutClusterCapacityProviders replaces the cluster's provider list: narrowing it to FARGATE
    drops FARGATE_SPOT, so a RunTask strategy naming FARGATE_SPOT is refused as unassociated while
    FARGATE still passes that check, and re-associating FARGATE_SPOT lifts the refusal.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecscp-")
    ecs.create_cluster(clusterName=name, tags=_TAGS)
    ctx.on_cleanup(_retrying(lambda: ecs.delete_cluster(cluster=name),
                             retry=("UpdateInProgressException", "ClusterContainsTasksException"),
                             not_found=("ClusterNotFoundException",)))
    td = _bridge_definition(ctx, ecs, name)
    spot = [{"capacityProvider": "FARGATE_SPOT", "weight": 1}]
    fargate = [{"capacityProvider": "FARGATE", "weight": 1}]

    _associate(ecs, name, ["FARGATE", "FARGATE_SPOT"], spot)
    both = ecs.describe_clusters(clusters=[name])["clusters"][0]
    assert sorted(both["capacityProviders"]) == ["FARGATE", "FARGATE_SPOT"], (
        f"providers after the first association: {both['capacityProviders']!r}")
    got = _error(lambda: ecs.run_task(cluster=name, taskDefinition=td, capacityProviderStrategy=spot))
    assert got == _LAUNCH_TYPE, (
        f"an associated FARGATE_SPOT must pass the association check and stop at the EC2-only "
        f"definition: expected {_LAUNCH_TYPE!r}, got {got!r}")

    _associate(ecs, name, ["FARGATE"], fargate)
    narrowed = ecs.describe_clusters(clusters=[name])["clusters"][0]
    assert (narrowed["capacityProviders"], narrowed["defaultCapacityProviderStrategy"]) == (
        ["FARGATE"], [{"capacityProvider": "FARGATE", "weight": 1, "base": 0}]), (
        f"the second put must REPLACE the list and strategy, got "
        f"{(narrowed['capacityProviders'], narrowed['defaultCapacityProviderStrategy'])!r}")
    got = _error(lambda: ecs.run_task(cluster=name, taskDefinition=td, capacityProviderStrategy=spot))
    assert got == _NOT_ASSOCIATED, (
        f"FARGATE_SPOT was dropped by the replacement: expected {_NOT_ASSOCIATED!r}, got {got!r}")
    got = _error(lambda: ecs.run_task(cluster=name, taskDefinition=td,
                                      capacityProviderStrategy=fargate))
    assert got == _LAUNCH_TYPE, (
        f"FARGATE is still associated: expected {_LAUNCH_TYPE!r}, got {got!r}")
    started = ecs.list_tasks(cluster=name)["taskArns"]
    assert started == [], f"no refused RunTask may start a task, found {len(started)}"

    _associate(ecs, name, ["FARGATE", "FARGATE_SPOT"], fargate)
    got = _error(lambda: ecs.run_task(cluster=name, taskDefinition=td, capacityProviderStrategy=spot))
    assert got == _LAUNCH_TYPE, (
        f"re-associating FARGATE_SPOT must lift the association refusal: expected "
        f"{_LAUNCH_TYPE!r}, got {got!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; a success raises, since real AWS refuses the call."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _retrying(undo, *, retry=(), not_found=(), timeout_s=420.0, interval_s=10.0):
    """A cleanup running undo(), retrying while a dependent drains; any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in retry or time.monotonic() >= deadline:
                    raise
            time.sleep(interval_s)

    return run_undo


def _associate(ecs, cluster: str, providers: list[str], strategy: list[dict]) -> None:
    """PutClusterCapacityProviders, then wait for the cluster attachment update to settle."""
    ecs.put_cluster_capacity_providers(cluster=cluster, capacityProviders=providers,
                                       defaultCapacityProviderStrategy=strategy)
    deadline = time.monotonic() + 180.0
    while True:
        c = ecs.describe_clusters(clusters=[cluster], include=["ATTACHMENTS"])["clusters"][0]
        if c.get("attachmentsStatus") in (None, "UPDATE_COMPLETE"):
            assert sorted(c["capacityProviders"]) == sorted(providers), (
                f"settled providers {c['capacityProviders']!r}, expected {sorted(providers)!r}")
            return
        assert c["attachmentsStatus"] != "UPDATE_FAILED", f"association failed: {c!r}"
        if time.monotonic() >= deadline:
            raise AssertionError(f"attachments still {c['attachmentsStatus']!r} after 180s")
        time.sleep(5.0)


def _bridge_definition(ctx, ecs, family: str) -> str:
    """An EC2-only bridge definition: Fargate refuses it, so no RunTask here can start a task."""
    arn = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128, "essential": True}],
        tags=_TAGS)["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
