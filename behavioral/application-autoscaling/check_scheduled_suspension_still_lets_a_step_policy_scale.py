"""scheduled-suspension-still-lets-a-step-policy-scale."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-suspension-still-lets-a-step-policy-scale"
GROUP = "suspend-resume"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]
_METRIC_NS = "Sim2Real/ApplicationAutoScaling"
_STEP_TO = 1
_SCHEDULED_FLOOR = 1
_SCHEDULED_CEILING = 2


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


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Delete a service unless a read shows it already INACTIVE; zero its count first."""
    found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    if all(s["status"] == "INACTIVE" for s in found):
        return
    ecs.update_service(cluster=cluster, service=service, desiredCount=0)
    ecs.delete_service(cluster=cluster, service=service, force=True)


def _services_gone(ecs, cluster: str, services: list, budget_s: float) -> list:
    """Wait until every deleted service reads INACTIVE; raise with their statuses on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        statuses = [s["status"] for s in
                    ecs.describe_services(cluster=cluster, services=services)["services"]]
        if all(st == "INACTIVE" for st in statuses):
            return statuses
        if time.monotonic() > deadline:
            raise AssertionError(f"services still {statuses!r} after {budget_s:.0f} s")
        time.sleep(2)


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _idle_services(ctx, ecs, count: int) -> list:
    """``count`` EC2-launch services at desired count 0 on one cluster with no instances."""
    cluster = ctx.unique_name("sim2real-aas-sched-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-aas-sched-td-"), requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                               "memory": 32, "essential": True}],
        tags=_ECS_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def))
    services = []
    names = []
    ctx.on_cleanup(lambda: names and _services_gone(ecs, cluster, names, 45))
    for _ in range(count):
        service = ctx.unique_name("sim2real-aas-sched-svc-")
        ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                           desiredCount=0, launchType="EC2", tags=_ECS_TAGS)
        names.append(service)
        ctx.on_cleanup(_teardown(
            lambda s=service: _drop_service(ecs, cluster, s), "ServiceNotFoundException"))
        services.append((cluster, service))
    return services


def _activities(aas, resource_id: str) -> list:
    out = []
    for page in aas.get_paginator("describe_scaling_activities").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM):
        out.extend(page["ScalingActivities"])
    return out


def _until(probe, done, what: str, budget_s: float):
    """Read ``probe()`` until ``done`` accepts it; raise naming ``what`` and the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f} s; last read {last!r}")
        time.sleep(2)


def _desired(ecs, cluster: str, service: str) -> int:
    return ecs.describe_services(cluster=cluster, services=[service])["services"][0]["desiredCount"]


def _bounds(aas, resource_id: str) -> list:
    targets = aas.describe_scalable_targets(
        ServiceNamespace=_NS, ResourceIds=[resource_id], ScalableDimension=_DIM)["ScalableTargets"]
    return [(t["MinCapacity"], t["MaxCapacity"], t["SuspendedState"]) for t in targets]


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-suspend-resume-scaling.html
@tags("axis:happy-path", "cap:c4", "concern:metrics", "concern:representation", "plane:control",
      "timing:real-time")
def run(ctx) -> None:
    """ScheduledScalingSuspended withholds only scheduled actions: a step policy's alarm still
    scales the suspended target, while the same scheduled action fires only on an unsuspended twin.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-suspend-resume-scaling.html
    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-step-scaling-policies.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    (cluster, subject), (_, twin) = _idle_services(ctx, ecs, 2)
    subject_id = f"service/{cluster}/{subject}"
    twin_id = f"service/{cluster}/{twin}"
    suspended = {"DynamicScalingInSuspended": False, "DynamicScalingOutSuspended": False,
                 "ScheduledScalingSuspended": True}

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=subject_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=3,
                                 SuspendedState=suspended)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=subject_id, ScalableDimension=_DIM),
        "ObjectNotFoundException"))
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=twin_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=3)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=twin_id, ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    policy = "step-to-one"
    policy_arn = aas.put_scaling_policy(
        ServiceNamespace=_NS, ResourceId=subject_id, ScalableDimension=_DIM, PolicyName=policy,
        PolicyType="StepScaling",
        StepScalingPolicyConfiguration={
            "AdjustmentType": "ExactCapacity", "Cooldown": 0, "MetricAggregationType": "Maximum",
            "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": _STEP_TO}],
        })["PolicyARN"]
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(
            ServiceNamespace=_NS, ResourceId=subject_id, ScalableDimension=_DIM,
            PolicyName=policy),
        "ObjectNotFoundException"))

    # With no container instances ECS never fulfils the new count, so an activity stays
    # InProgress; the service's desired count is the effect read instead.
    # One action at the same minute on both targets: the twin's run is the barrier for the subject.
    fire = (datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
            + datetime.timedelta(minutes=2))
    action = "floor-at-one"
    for resource_id in (subject_id, twin_id):
        aas.put_scheduled_action(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            ScheduledActionName=action, Schedule=f"at({fire:%Y-%m-%dT%H:%M:%S})",
            ScalableTargetAction={"MinCapacity": _SCHEDULED_FLOOR,
                                  "MaxCapacity": _SCHEDULED_CEILING})
        ctx.on_cleanup(_teardown(
            lambda r=resource_id: aas.delete_scheduled_action(
                ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM,
                ScheduledActionName=action),
            "ObjectNotFoundException"))

    alarm = ctx.unique_name("sim2real-aas-sched-alarm-")
    dims = [{"Name": "Service", "Value": subject}]
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=_METRIC_NS, MetricName="Backlog", Dimensions=dims,
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="ignore",
        AlarmActions=[policy_arn], Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))
    cw.put_metric_data(Namespace=_METRIC_NS, MetricData=[
        {"MetricName": "Backlog", "Dimensions": dims, "Value": 5.0, "Unit": "Count"}])

    by_policy = f"monitor alarm {alarm} in state ALARM triggered policy {policy}"
    by_action = f"scheduled action name {action} was triggered"
    stepped = _until(
        lambda: [a for a in _activities(aas, subject_id) if a["Cause"] == by_policy],
        bool, "the step policy scaling the scheduled-suspended target", 420)
    assert stepped, f"no step activity on the suspended target: {stepped!r}"
    subject_desired = _until(lambda: _desired(ecs, cluster, subject), lambda n: n == _STEP_TO,
                             f"the suspended service reaching desired count {_STEP_TO}", 60)
    assert subject_desired == _STEP_TO, f"the suspended service sits at {subject_desired!r}"

    twin_acts = _until(
        lambda: [a for a in _activities(aas, twin_id) if a["Cause"] == by_action],
        bool, f"the scheduled action due at {fire:%H:%M} UTC running on the unsuspended twin", 300)
    assert twin_acts, f"the twin recorded no scheduled activity: {twin_acts!r}"
    twin_desired = _until(lambda: _desired(ecs, cluster, twin), lambda n: n == _SCHEDULED_FLOOR,
                          f"the twin reaching desired count {_SCHEDULED_FLOOR}", 60)
    assert twin_desired == _SCHEDULED_FLOOR, f"the twin sits at {twin_desired!r}"

    withheld = [(a["Cause"], a["StatusCode"]) for a in _activities(aas, subject_id)
                if a["Cause"] == by_action]
    assert withheld == [], (
        f"the scheduled-suspended target ran the scheduled action: {withheld!r}")
    subject_bounds = _bounds(aas, subject_id)
    assert subject_bounds == [(0, 3, suspended)], (
        f"the suspended target reads (min, max, suspended state) {subject_bounds!r}; the withheld "
        f"action must leave the bounds at (0, 3) and the suspension in place")
    twin_bounds = [b[:2] for b in _bounds(aas, twin_id)]
    assert twin_bounds == [(_SCHEDULED_FLOOR, _SCHEDULED_CEILING)], (
        f"the twin reads (min, max) {twin_bounds!r} after its scheduled action ran")
    assert _desired(ecs, cluster, subject) == _STEP_TO, (
        "the suspended service left the step policy's desired count")

    # A service that held a desired count drains for longer than a teardown may wait, so the
    # targets go first and the services are retired here.
    for resource_id in (subject_id, twin_id):
        aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                       ScalableDimension=_DIM)
    for service in (subject, twin):
        _drop_service(ecs, cluster, service)
    statuses = _services_gone(ecs, cluster, [subject, twin], 240)
    assert statuses == ["INACTIVE", "INACTIVE"], f"the retired services read {statuses!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
