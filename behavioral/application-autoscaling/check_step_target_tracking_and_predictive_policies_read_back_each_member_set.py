"""step-target-tracking-and-predictive-policies-read-back-each-member-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "step-target-tracking-and-predictive-policies-read-back-each-member-set"
GROUP = "round-trip"
SERVICES = ["application-autoscaling"]

NAMESPACE = "ecs"
DIMENSION = "ecs:service:DesiredCount"
CONFIG_KEYS = (
    "StepScalingPolicyConfiguration",
    "TargetTrackingScalingPolicyConfiguration",
    "PredictiveScalingPolicyConfiguration",
)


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


def _drop_alarms(cw, names) -> None:
    """Delete any policy alarm the policy's own delete left behind."""
    left = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmNames=list(names)):
        left.extend(a["AlarmName"] for a in page["MetricAlarms"])
    if left:
        cw.delete_alarms(AlarmNames=left)


def _policies_named(aas, resource_id: str, names):
    found = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION,
        PolicyNames=list(names),
    ):
        found.extend(page["ScalingPolicies"])
    return {p["PolicyName"]: p for p in found}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A step, a target tracking and a predictive policy on one ECS service each read back from
    DescribeScalingPolicies with the configuration PutScalingPolicy set, member for member.
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-aas-pol-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(
        _teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException")
    )
    # No container instance joins the cluster and the service wants no task, so nothing runs.
    family = ctx.unique_name("sim2real-aas-pol-td-")
    task_def = ecs.register_task_definition(
        family=family,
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
    service = ctx.unique_name("sim2real-aas-pol-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=task_def,
        desiredCount=0, launchType="EC2", tags=label,
    )
    ctx.on_cleanup(lambda: _retire_service(ecs, cluster, service, 40.0))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION,
        MinCapacity=0, MaxCapacity=4,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: aas.deregister_scalable_target(
                ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=DIMENSION
            ),
            "ObjectNotFoundException",
        )
    )

    sent = {
        ctx.unique_name("sim2real-aas-step-"): (
            "StepScaling",
            "StepScalingPolicyConfiguration",
            {
                "AdjustmentType": "PercentChangeInCapacity",
                "StepAdjustments": [
                    {"MetricIntervalLowerBound": 0.0, "MetricIntervalUpperBound": 12.5,
                     "ScalingAdjustment": 25},
                    {"MetricIntervalLowerBound": 12.5, "ScalingAdjustment": 50},
                ],
                "MinAdjustmentMagnitude": 2,
                "Cooldown": 45,
                "MetricAggregationType": "Maximum",
            },
        ),
        ctx.unique_name("sim2real-aas-track-"): (
            "TargetTrackingScaling",
            "TargetTrackingScalingPolicyConfiguration",
            {
                "TargetValue": 47.5,
                "CustomizedMetricSpecification": {
                    "MetricName": "MemoryUtilization",
                    "Namespace": "AWS/ECS",
                    "Dimensions": [
                        {"Name": "ClusterName", "Value": cluster},
                        {"Name": "ServiceName", "Value": service},
                    ],
                    "Statistic": "Maximum",
                    "Unit": "Percent",
                },
                "ScaleOutCooldown": 35,
                "ScaleInCooldown": 150,
                "DisableScaleIn": True,
            },
        ),
        ctx.unique_name("sim2real-aas-pred-"): (
            "PredictiveScaling",
            "PredictiveScalingPolicyConfiguration",
            {
                "MetricSpecifications": [
                    {"TargetValue": 35.0,
                     "PredefinedMetricPairSpecification": {
                         "PredefinedMetricType": "ECSServiceMemoryUtilization"}},
                ],
                "Mode": "ForecastOnly",
                "SchedulingBufferTime": 900,
                "MaxCapacityBreachBehavior": "IncreaseMaxCapacity",
                "MaxCapacityBuffer": 20,
            },
        ),
    }
    put = {}
    for name, (policy_type, key, config) in sent.items():
        ctx.on_cleanup(
            _teardown(
                lambda n=name: aas.delete_scaling_policy(
                    ServiceNamespace=NAMESPACE, ResourceId=resource_id,
                    ScalableDimension=DIMENSION, PolicyName=n,
                ),
                "ObjectNotFoundException",
            )
        )
        out = aas.put_scaling_policy(
            PolicyName=name, ServiceNamespace=NAMESPACE, ResourceId=resource_id,
            ScalableDimension=DIMENSION, PolicyType=policy_type, **{key: config},
        )
        alarm_names = sorted(a["AlarmName"] for a in out.get("Alarms", []))
        if alarm_names:
            ctx.on_cleanup(lambda names=tuple(alarm_names): _drop_alarms(cw, names))
        arn = out.get("PolicyARN", "")
        prefix = f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:scalingPolicy:"
        suffix = f":resource/ecs/{resource_id}:policyName/{name}"
        assert arn.startswith(prefix) and arn.endswith(suffix), (
            f"the {policy_type} put returned an ARN with "
            f"{'the expected' if arn.startswith(prefix) else 'another account, Region or type'} "
            f"prefix and {'the' if arn.endswith(suffix) else 'a different'} resource suffix"
        )
        put[name] = (arn, alarm_names)

    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        stored = _policies_named(aas, resource_id, sent)
        if set(stored) == set(sent):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(stored)} of {len(sent)} policies described after {cap:.0f}s"
            )
        time.sleep(2)

    for name, (policy_type, key, config) in sent.items():
        got = stored[name]
        arn, alarm_names = put[name]
        ident = {k: got.get(k) for k in
                 ("PolicyType", "ServiceNamespace", "ResourceId", "ScalableDimension")}
        assert ident == {"PolicyType": policy_type, "ServiceNamespace": NAMESPACE,
                         "ResourceId": resource_id, "ScalableDimension": DIMENSION}, (
            f"the {policy_type} policy reads back identified as {ident!r}"
        )
        assert got.get("PolicyARN") == arn, (
            f"the {policy_type} policy reads back with "
            f"{'no' if not got.get('PolicyARN') else 'a different'} ARN than the put returned"
        )
        assert got.get(key) == config, (
            f"the {policy_type} configuration reads back as {got.get(key)!r}, sent as {config!r}"
        )
        others = sorted(k for k in CONFIG_KEYS if k != key and k in got)
        assert others == [], f"the {policy_type} policy also carries {others!r}"
        described = sorted(a["AlarmName"] for a in got.get("Alarms", []))
        assert described == alarm_names, (
            f"the {policy_type} policy describes {len(described)} alarm(s), "
            f"the put returned {len(alarm_names)}"
        )

    tracking = next(n for n, (t, _, _) in sent.items() if t == "TargetTrackingScaling")
    # DisableScaleIn leaves the policy only its scale-out alarm.
    assert len(put[tracking][1]) == 1, (
        f"the target tracking policy created {len(put[tracking][1])} alarm(s), expected 1"
    )
    untracked = {sent[n][0]: put[n][1] for n in sent if n != tracking}
    assert untracked == {"StepScaling": [], "PredictiveScaling": []}, (
        f"policies that manage no alarm returned alarms {untracked!r}"
    )

    _finish(ctx, aas, ecs, cluster, service, resource_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
