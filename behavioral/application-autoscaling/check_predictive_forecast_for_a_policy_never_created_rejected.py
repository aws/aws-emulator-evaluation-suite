"""predictive-forecast-for-a-policy-never-created-rejected."""
from __future__ import annotations

import datetime
import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "predictive-forecast-for-a-policy-never-created-rejected"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the forecast to be refused, but it returned {result!r}")


def _retire_service(ecs, cluster: str, service: str) -> None:
    """Delete the service and wait until ECS reports it INACTIVE, so the cluster can go."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + 40
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if all(s["status"] == "INACTIVE" for s in found):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {[s['status'] for s in found]!r} after 40 s")
        time.sleep(2)


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _idle_service(ctx, ecs) -> str:
    """An EC2-launch service at desired count 0 on a cluster with no instances; its resource id."""
    cluster = ctx.unique_name("sim2real-aas-fcst-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    family = ctx.unique_name("sim2real-aas-fcst-td-")
    task_def = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                               "memory": 32, "essential": True}],
        tags=_ECS_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-aas-fcst-svc-")
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                       desiredCount=0, launchType="EC2", tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: _retire_service(ecs, cluster, service),
                             "ServiceNotFoundException", "ClusterNotFoundException"))
    return f"service/{cluster}/{service}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetPredictiveScalingForecast answers a predictive policy on a target with no metric history
    with NaN capacity points inside the window, and refuses a policy name the target never had.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_GetPredictiveScalingForecast.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    resource_id = _idle_service(ctx, ecs)

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=1)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    policy = "forecast-cpu"
    aas.put_scaling_policy(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM, PolicyName=policy,
        PolicyType="PredictiveScaling",
        PredictiveScalingPolicyConfiguration={
            "MetricSpecifications": [{
                "TargetValue": 40.0,
                "PredefinedMetricPairSpecification": {"PredefinedMetricType": "ECSServiceCPUUtilization"},
            }],
            "Mode": "ForecastOnly",
        })
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyName=policy),
        "ObjectNotFoundException"))

    start = datetime.datetime.now(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
    window = {"StartTime": start, "EndTime": start + datetime.timedelta(hours=6)}
    forecast = aas.get_predictive_scaling_forecast(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyName=policy, **window)
    capacity = forecast["CapacityForecast"]
    stamps, values = capacity["Timestamps"], capacity["Values"]
    assert stamps and len(stamps) == len(values), (
        f"the forecast for the stored predictive policy answered {forecast!r}; expected a "
        "capacity forecast pairing at least one timestamp with a value")
    outside = [t for t in stamps if not window["StartTime"] <= t <= window["EndTime"]]
    assert not outside, (
        f"capacity forecast timestamps {outside!r} fall outside the sent window {window!r}")
    assert stamps == sorted(set(stamps)), (
        f"capacity forecast timestamps {stamps!r} are not distinct and ascending")
    assert all(math.isnan(float(v)) for v in values), (
        f"capacity forecast values {values!r} for a target with no metric history; "
        "expected NaN at every point")

    missing = f"{policy}-absent"
    refused = _refusal(lambda: aas.get_predictive_scaling_forecast(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyName=missing, **window))
    assert refused == ("ValidationException", (
        f"No predictive scaling policy with the name {missing} found. "
        "Verify the policy name and try again.")), (
        f"a forecast for the never-created policy {missing!r} answered {refused!r}")

    stored = [p["PolicyName"] for p in aas.describe_scaling_policies(
        ServiceNamespace=_NS, ResourceId=resource_id)["ScalingPolicies"]]
    assert stored == [policy], (
        f"the target lists policies {stored!r} after the refused forecast; expected only {policy!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
