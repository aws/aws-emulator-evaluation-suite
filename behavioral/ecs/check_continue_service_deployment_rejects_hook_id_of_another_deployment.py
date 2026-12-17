"""continue-service-deployment-rejects-hook-id-of-another-deployment."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "continue-service-deployment-rejects-hook-id-of-another-deployment"
GROUP = "service-deployment"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TERMINAL = "Continuing a service deployment is not allowed for service deployment in terminal states."
_WRONG_HOOK = "Provided hookId is either completed, unavailable, or not associated with the given Resource ARN"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait_for(ctx, read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + min(budget_s, max(30.0, (ctx.time_left() or budget_s) - 60.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _deployment(ecs, arn: str) -> dict:
    return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]


def _paused_hooks(ecs, arn: str) -> list[str]:
    return [
        h["hookId"] for h in _deployment(ecs, arn).get("lifecycleHookDetails", [])
        if h.get("status") == "AWAITING_ACTION"
    ]


def _deployment_arns(ecs, cluster: str, service: str) -> set[str]:
    arns, token = set(), None
    while True:
        page = ecs.list_service_deployments(
            cluster=cluster, service=service, **({"nextToken": token} if token else {})
        )
        arns.update(d["serviceDeploymentArn"] for d in page.get("serviceDeployments", []))
        token = page.get("nextToken")
        if not token:
            return arns


def _delete_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service and wait until it reads INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 300
    pause = 2.0
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still reads {found[0]['status']!r} 300 s after delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ContinueServiceDeployment refuses a live hookId that belongs to another paused deployment,
    leaving both paused; each deployment then continues only with the hookId it reports itself.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContinueServiceDeployment.html
    """
    ecs = ctx.client("ecs")
    net = ctx.network()
    subnets = list(net.subnet_ids[:2])

    cluster = ecs.create_cluster(
        clusterName=ctx.unique_name("sim2real-ecshook-"), tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecshook-td-")
    revisions = []
    for label in ("first", "second"):
        arn = ecs.register_task_definition(
            family=family,
            networkMode="awsvpc",
            requiresCompatibilities=["FARGATE"],
            cpu="256",
            memory="512",
            containerDefinitions=[{
                "name": "idle", "image": _IMAGE, "essential": True,
                "command": ["sleep", "3600"], "environment": [{"name": "REVISION", "value": label}],
            }],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException"))
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a), "ClientException"))
        revisions.append(arn)

    # desiredCount 0: the deployment still walks its lifecycle stages and pauses at the hook,
    # with no task to start.
    services = []
    for side in ("left", "right"):
        name = ctx.unique_name(f"sim2real-ecshook-{side}-")
        ecs.create_service(
            cluster=cluster,
            serviceName=name,
            taskDefinition=revisions[0],
            desiredCount=0,
            launchType="FARGATE",
            networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "assignPublicIp": "DISABLED"}},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        ctx.on_cleanup(lambda n=name: _delete_service(ecs, cluster, n))
        services.append(name)

    initial = {}
    for name in services:
        initial[name] = _wait_for(
            ctx, lambda n=name: _deployment_arns(ecs, cluster, n), lambda arns: len(arns) == 1,
            f"the first deployment of {name} to list", 180,
        )
        _wait_for(
            ctx, lambda n=name: _deployment(ecs, next(iter(initial[n])))["status"],
            lambda s: s == "SUCCESSFUL", f"the first deployment of {name} to finish", 600,
        )

    paused = {}
    for name in services:
        ecs.update_service(
            cluster=cluster,
            service=name,
            taskDefinition=revisions[1],
            deploymentConfiguration={
                "strategy": "BLUE_GREEN",
                "bakeTimeInMinutes": 0,
                "lifecycleHooks": [{
                    "targetType": "PAUSE",
                    "lifecycleStages": ["PRE_SCALE_UP"],
                    "timeoutConfiguration": {"timeoutInMinutes": 60, "action": "ROLLBACK"},
                }],
            },
        )
        new = _wait_for(
            ctx, lambda n=name: _deployment_arns(ecs, cluster, n) - initial[n], lambda arns: len(arns) == 1,
            f"the blue/green deployment of {name} to list", 180,
        )
        arn = next(iter(new))
        hooks = _wait_for(
            ctx, lambda a=arn: _paused_hooks(ecs, a), lambda hs: len(hs) == 1,
            f"the deployment of {name} to pause at its hook", 600,
        )
        paused[name] = (arn, hooks[0])

    (left_dep, left_hook), (right_dep, right_hook) = paused[services[0]], paused[services[1]]
    assert left_hook != right_hook, "two deployments reported the same hookId"

    crossed = _refusal(lambda: ecs.continue_service_deployment(
        serviceDeploymentArn=left_dep, hookId=right_hook, action="CONTINUE",
    ))
    assert crossed == ("InvalidParameterException", _WRONG_HOOK), (
        f"continuing one deployment with the other's live hookId answered {crossed!r}"
    )
    assert _paused_hooks(ecs, left_dep) == [left_hook], (
        f"the refused call moved the targeted deployment: paused hooks {_paused_hooks(ecs, left_dep)!r}"
    )
    assert _paused_hooks(ecs, right_dep) == [right_hook], (
        f"the refused call moved the hook's own deployment: paused hooks {_paused_hooks(ecs, right_dep)!r}"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=left_dep, hookId=left_hook, action="CONTINUE")
    left_final = _wait_for(
        ctx, lambda: _deployment(ecs, left_dep)["status"],
        lambda s: s in ("SUCCESSFUL", "ROLLBACK_SUCCESSFUL", "STOPPED", "ROLLBACK_FAILED"),
        "the continued deployment to finish", 600,
    )
    assert left_final == "SUCCESSFUL", f"the deployment continued with its own hookId ended {left_final!r}"
    assert _paused_hooks(ecs, right_dep) == [right_hook], (
        f"continuing one service moved the other: paused hooks {_paused_hooks(ecs, right_dep)!r}"
    )

    spent = _refusal(lambda: ecs.continue_service_deployment(
        serviceDeploymentArn=left_dep, hookId=left_hook, action="CONTINUE",
    ))
    assert spent == ("InvalidParameterException", _TERMINAL), (
        f"reusing a hookId whose deployment already finished answered {spent!r}"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=right_dep, hookId=right_hook, action="CONTINUE")
    right_final = _wait_for(
        ctx, lambda: _deployment(ecs, right_dep)["status"],
        lambda s: s in ("SUCCESSFUL", "ROLLBACK_SUCCESSFUL", "STOPPED", "ROLLBACK_FAILED"),
        "the second continued deployment to finish", 600,
    )
    assert right_final == "SUCCESSFUL", f"the second deployment ended {right_final!r}"
    for name in services:
        svc = ecs.describe_services(cluster=cluster, services=[name])["services"][0]
        assert svc["taskDefinition"] == revisions[1], (
            f"{name} runs revision {svc['taskDefinition'].rsplit(':', 1)[-1]!r} after its deployment, expected 2"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
