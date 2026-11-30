"""fargate-task-set-without-network-configuration-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-task-set-without-network-configuration-rejected"
GROUP = "overly-permissive"
SERVICES = ["ecs"]

_CONTAINER = {
    "name": "app",
    "image": "public.ecr.aws/docker/library/busybox:1.36",
    "essential": True,
    "command": ["sh", "-c", "sleep 3600"],
}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTaskSet on an EXTERNAL-controller service, for an awsvpc Fargate task
    definition, with no networkConfiguration is refused InvalidParameterException;
    the identical call carrying one creates the task set.
    """
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-flint-motion-")
    net = ctx.network()

    cluster = ecs.create_cluster(
        clusterName=tok, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]["clusterName"]
    ctx.on_cleanup(_teardown_cluster(ecs, cluster))

    td = ecs.register_task_definition(
        family=tok, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256",
        memory="512", containerDefinitions=[_CONTAINER],
        tags=[{"key": "sim2real", "value": CHECK}])["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown_taskdef(ecs, td))

    service = f"{tok}-svc"
    ecs.create_service(
        cluster=cluster, serviceName=service, desiredCount=0,
        deploymentController={"type": "EXTERNAL"},
        tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_service(cluster=cluster, service=service, force=True),
        "ServiceNotFoundException"))

    good = ecs.create_task_set(
        cluster=cluster, service=service, taskDefinition=td, launchType="FARGATE",
        scale={"value": 100.0, "unit": "PERCENT"},
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids, "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}])["taskSet"]
    good_id = good["taskSetArn"]
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_task_set(cluster=cluster, service=service, taskSet=good_id, force=True),
        "ResourceNotFoundException"))
    assert good["status"] in ("ACTIVE", "PRIMARY"), (
        f"the control task set should be ACTIVE or PRIMARY, got {good['status']!r}"
    )
    assert _task_set_ids(ecs, cluster, service) == [good_id], (
        f"expected an independent read to show only the control task set {good_id!r}, "
        f"got {_task_set_ids(ecs, cluster, service)!r}"
    )

    code, message = _error(lambda: ecs.create_task_set(
        cluster=cluster, service=service, taskDefinition=td, launchType="FARGATE",
        scale={"value": 100.0, "unit": "PERCENT"}))
    assert code == "InvalidParameterException", (
        f"a CreateTaskSet for an awsvpc task def with no networkConfiguration should be "
        f"refused InvalidParameterException, got {code!r} ({message})"
    )
    expected_message = "Network Configuration must be provided when networkMode 'awsvpc' is specified."
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    assert _task_set_ids(ecs, cluster, service) == [good_id], (
        f"the refused CreateTaskSet must not have created anything beyond the control, "
        f"got {_task_set_ids(ecs, cluster, service)!r}"
    )


def _task_set_ids(ecs, cluster: str, service: str) -> list[str]:
    """Every task set arn on `service`, read via DescribeServices -- a different operation
    than CreateTaskSet, so this cannot echo the mutating call's own response."""
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    return [ts["taskSetArn"] for ts in svc["taskSets"]]


def _teardown_taskdef(ecs, arn: str):
    """Deregisters then deletes task definition `arn`; raises unless it is already gone."""

    def run_undo() -> None:
        try:
            ecs.deregister_task_definition(taskDefinition=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException":
                raise
        ecs.delete_task_definitions(taskDefinitions=[arn])

    return run_undo


def _teardown(undo, *not_found: str):
    """``undo()``, raising unless the resource is already gone (one of ``not_found``)."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _teardown_cluster(ecs, cluster: str):
    """Deletes `cluster` once its services have finished draining; raises if they never do."""

    def run_undo() -> None:
        deadline = time.monotonic() + 180
        while True:
            arns = ecs.list_services(cluster=cluster).get("serviceArns", [])
            live = [s for s in (ecs.describe_services(cluster=cluster, services=arns)["services"]
                                if arns else []) if s["status"] != "INACTIVE"]
            if not live:
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"service(s) still draining in cluster {cluster}: {live}")
            time.sleep(5)
        try:
            ecs.delete_cluster(cluster=cluster)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The `(code, message)` fn() raises; RAISES itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
