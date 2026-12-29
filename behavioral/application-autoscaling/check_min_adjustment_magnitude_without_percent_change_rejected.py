"""min-adjustment-magnitude-without-percent-change-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "min-adjustment-magnitude-without-percent-change-rejected"
GROUP = "policy-validation"
SERVICES = ["application-autoscaling"]

NAMESPACE = "ecs"
DIMENSION = "ecs:service:DesiredCount"


def _teardown(undo, *not_found: str):
    """A cleanup that treats only the named not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _service_status(ecs, cluster: str, service: str):
    found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    return found[0]["status"] if found else None


def _retire_service(ecs, cluster: str, service: str, budget_s: float) -> None:
    """Force-delete the service unless it is gone, then wait until ECS reports it INACTIVE."""
    status = _service_status(ecs, cluster, service)
    if status in (None, "INACTIVE"):
        return
    if status == "ACTIVE":
        ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + budget_s
    while True:
        status = _service_status(ecs, cluster, service)
        if status in (None, "INACTIVE"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _finish(ctx, aas, ecs, cluster: str, service: str, resource_id: str) -> None:
    """Deregister the target, then drain the service inside the run, where the wait has room."""
    aas.deregister_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION
    )
    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    _retire_service(ecs, cluster, service, budget)


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _policies(aas, resource_id: str):
    found = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION
    ):
        found.extend(page["ScalingPolicies"])
    return {p["PolicyName"]: p for p in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A step policy giving MinAdjustmentMagnitude with ChangeInCapacity is refused with
    ValidationException and stores nothing; the same policy with PercentChangeInCapacity is taken.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_StepScalingPolicyConfiguration.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-aas-mag-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(
        _teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException")
    )
    # No container instance joins the cluster and the service wants no task, so nothing runs.
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-aas-mag-td-"),
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[
            {
                "name": "app",
                "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                "memory": 64,
                "essential": True,
            }
        ],
        tags=label,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-aas-mag-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=task_def,
        desiredCount=0, launchType="EC2", tags=label,
    )
    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, service, 40.0))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION,
        MinCapacity=0, MaxCapacity=3,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: aas.deregister_scalable_target(
                ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION
            ),
            "ObjectNotFoundException",
        )
    )

    policy = ctx.unique_name("sim2real-aas-mag-pol-")
    ctx.on_cleanup(
        _teardown(
            lambda: aas.delete_scaling_policy(
                ServiceNamespace=NAMESPACE, ResourceId=resource_id,
                ScalableDimension=DIMENSION, PolicyName=policy,
            ),
            "ObjectNotFoundException",
        )
    )

    def put(adjustment_type: str):
        return aas.put_scaling_policy(
            PolicyName=policy, ServiceNamespace=NAMESPACE, ResourceId=resource_id,
            ScalableDimension=DIMENSION, PolicyType="StepScaling",
            StepScalingPolicyConfiguration={
                "AdjustmentType": adjustment_type,
                "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": 30}],
                "MinAdjustmentMagnitude": 2,
                "Cooldown": 60,
            },
        )

    got = _refusal(lambda: put("ChangeInCapacity"))
    assert got == (
        "ValidationException",
        "Minimum adjustment magnitude is only allowed for adjustment type PercentChangeInCapacity",
    ), f"the policy drew {got!r}"

    stored = _policies(aas, resource_id)
    assert stored == {}, f"the refused put left policies {sorted(stored)!r} on the service"

    put("PercentChangeInCapacity")
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        stored = _policies(aas, resource_id)
        if policy in stored:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the percent-change policy was not described within {cap:.0f}s")
        time.sleep(2)
    config = stored[policy].get("StepScalingPolicyConfiguration", {})
    read = (config.get("AdjustmentType"), config.get("MinAdjustmentMagnitude"))
    assert read == ("PercentChangeInCapacity", 2), (
        f"the accepted policy reads back with adjustment type and magnitude {read!r}"
    )

    _finish(ctx, aas, ecs, cluster, service, resource_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
