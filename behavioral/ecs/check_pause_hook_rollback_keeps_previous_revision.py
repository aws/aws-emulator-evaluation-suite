"""pause-hook-rollback-keeps-previous-revision."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hook-rollback-keeps-previous-revision"
GROUP = "service-deployments"
SERVICES = ["ecs"]

_AL2023 = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TAG = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until ECS reports it INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    _wait_for(
        lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
        lambda svcs: not svcs or svcs[0]["status"] == "INACTIVE",
        "service INACTIVE after delete",
        240,
    )


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _register(ctx, ecs, family: str) -> str:
    arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "idle", "image": _AL2023, "command": ["sleep", "600"], "essential": True}],
        tags=_TAG,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_task_definition(ecs, arn), "ClientException"))
    return arn


def _deployment(ecs, arn: str) -> dict:
    got = ecs.describe_service_deployments(serviceDeploymentArns=[arn])
    assert not got["failures"], f"DescribeServiceDeployments failures: {got['failures']!r}"
    return got["serviceDeployments"][0]


def _paused_hook(ecs, arn: str) -> dict:
    """Wait for ``arn`` to pause at its hook and return that hook's detail."""
    paused = _wait_for(
        lambda: _deployment(ecs, arn),
        lambda d: any(h.get("status") == "AWAITING_ACTION" for h in d.get("lifecycleHookDetails", [])),
        "a lifecycle hook AWAITING_ACTION",
        300,
    )
    hook = next(h for h in paused["lifecycleHookDetails"] if h["status"] == "AWAITING_ACTION")
    assert re.fullmatch(r"ecs-pause-[A-Za-z0-9_-]+", hook.get("hookId") or ""), (
        f"the paused hook's hookId is not an ecs-pause- id (length {len(hook.get('hookId') or '')})"
    )
    return hook


def _deployment_arns(ctx, ecs, cluster: str, service: str) -> list:
    """The service's deployment ARNs, each checked to name this account, cluster and service."""
    arns = [d["serviceDeploymentArn"] for d in ecs.list_service_deployments(
        cluster=cluster, service=service, status=["PENDING", "IN_PROGRESS", "SUCCESSFUL", "STOPPED",
                                                  "ROLLBACK_REQUESTED", "ROLLBACK_IN_PROGRESS",
                                                  "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"],
    )["serviceDeployments"]]
    shape = rf"arn:aws:ecs:{re.escape(ctx.region)}:{ctx.account}:service-deployment/{re.escape(cluster)}/{re.escape(service)}/[A-Za-z0-9_-]+"
    bad = [a for a in arns if not re.fullmatch(shape, a)]
    assert not bad, f"{len(bad)} of {len(arns)} listed deployment ARNs do not name this cluster and service"
    return arns


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ContinueServiceDeployment with ROLLBACK on an update paused at a PAUSE hook ends that deployment
    ROLLBACK_SUCCESSFUL, and the service keeps running the revision it ran before the update.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/continue-service-deployment.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContinueServiceDeployment.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()

    cluster = ctx.unique_name("sim2real-hookrb-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-hookrb-td-")
    first = _register(ctx, ecs, family)

    service = ctx.unique_name("sim2real-hookrb-svc-")
    ecs.create_service(
        cluster=cluster,
        serviceName=service,
        taskDefinition=first,
        desiredCount=0,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:2], "securityGroups": [net.security_group_id], "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={
            "strategy": "BLUE_GREEN",
            "bakeTimeInMinutes": 0,
            "lifecycleHooks": [{"targetType": "PAUSE", "lifecycleStages": ["PRE_SCALE_UP"]}],
        },
        tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    initial = _wait_for(lambda: _deployment_arns(ctx, ecs, cluster, service), bool, "the initial deployment", 60)[0]
    ecs.continue_service_deployment(
        serviceDeploymentArn=initial, hookId=_paused_hook(ecs, initial)["hookId"], action="CONTINUE")
    settled = _wait_for(
        lambda: _deployment(ecs, initial)["status"],
        lambda s: s in ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"),
        "the initial deployment finishing",
        600,
    )
    assert settled == "SUCCESSFUL", f"the continued initial deployment ended {settled!r}"

    second = _register(ctx, ecs, family)
    ecs.update_service(cluster=cluster, service=service, taskDefinition=second)
    update = _wait_for(
        lambda: [a for a in _deployment_arns(ctx, ecs, cluster, service) if a != initial],
        bool,
        "the update's deployment",
        60,
    )[0]
    hook = _paused_hook(ecs, update)
    ecs.continue_service_deployment(serviceDeploymentArn=update, hookId=hook["hookId"], action="ROLLBACK")

    final = _wait_for(
        lambda: _deployment(ecs, update),
        lambda d: d["status"] in ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED"),
        "the rolled-back deployment finishing",
        600,
    )
    assert final["status"] == "ROLLBACK_SUCCESSFUL", f"the deployment rolled back at its hook ended {final['status']!r}"
    running = ecs.describe_services(cluster=cluster, services=[service])["services"][0]["taskDefinition"]
    assert running == first, (
        f"after the rollback the service runs revision {running.rsplit(':', 1)[-1]!r}, "
        f"expected the pre-update revision {first.rsplit(':', 1)[-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
