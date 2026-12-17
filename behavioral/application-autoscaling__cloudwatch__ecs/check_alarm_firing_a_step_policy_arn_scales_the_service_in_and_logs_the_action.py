"""alarm-firing-a-step-policy-arn-scales-the-service-in-and-logs-the-action."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'alarm-firing-a-step-policy-arn-scales-the-service-in-and-logs-the-action'
GROUP = 'alarm-driven-scaling'
SERVICES = ['application-autoscaling', 'cloudwatch', 'ecs']

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_METRIC_NS = "Sim2Real/StepScaling"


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


def _remove_service(ecs, cluster: str, service: str) -> None:
    ecs.delete_service(cluster=cluster, service=service, force=True)
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _remove_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _remove_cluster(ecs, cluster: str) -> None:
    """A cluster whose service was just deleted can refuse deletion briefly; retry, bounded."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code not in ("ClusterContainsServicesException", "ClusterContainsTasksException") \
                    or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _service_wanting_one_task(ctx, ecs) -> tuple[str, str]:
    """A service asking for one task in a cluster with no container instances to place it on."""
    cluster = ctx.unique_name("sim2real-xsvc-cl-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _remove_cluster(ecs, cluster))
    arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-td-"), requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{
            "name": "noop", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "memory": 32, "essential": True, "command": ["true"],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _remove_task_definition(ecs, arn))
    service = ctx.unique_name("sim2real-xsvc-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=arn, desiredCount=1,
        launchType="EC2", tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_service(ecs, cluster, service),
                             "ServiceNotFoundException"))
    return cluster, service


def _activities(aas, resource_id: str) -> list:
    pages = aas.get_paginator("describe_scaling_activities").paginate(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM
    )
    return [a for page in pages for a in page["ScalingActivities"]]


def _wait_for(read, what: str, budget_s: float):
    """Poll ``read() -> (value, done)`` every 2 s until done; raise quoting the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        last, done = read()
        if done:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:metrics", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """A metric alarm whose action is a step policy's PolicyARN runs that policy once its metric
    breaches: the service's desired count drops by the step, and the alarm logs the action.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-actions.html
    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScalingPolicy.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")

    cluster, service = _service_wanting_one_task(ctx, ecs)
    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        MinCapacity=0, MaxCapacity=1,
    )
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))

    policy_name = ctx.unique_name("sim2real-xsvc-step-")
    put = aas.put_scaling_policy(
        PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_DIM, PolicyType="StepScaling",
        StepScalingPolicyConfiguration={
            "AdjustmentType": "ChangeInCapacity",
            "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": -1}],
            "Cooldown": 0,
            "MetricAggregationType": "Maximum",
        },
    )
    policy_arn = put["PolicyARN"]
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(
            PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))
    prefix = f"arn:aws:autoscaling:{ctx.region}:{ctx.account}:scalingPolicy:"
    suffix = f":resource/ecs/{resource_id}:policyName/{policy_name}"
    assert policy_arn.startswith(prefix) and policy_arn.endswith(suffix), (
        f"PolicyARN has the shape {policy_arn!r}, not {prefix}<id>{suffix}"
    )
    listed = aas.describe_scaling_policies(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyNames=[policy_name],
    )["ScalingPolicies"]
    assert [p["PolicyARN"] for p in listed] == [policy_arn], (
        f"DescribeScalingPolicies lists {len(listed)} policies whose ARNs differ from the one "
        f"PutScalingPolicy returned"
    )

    alarm = ctx.unique_name("sim2real-xsvc-drain-")
    dims = [{"Name": "Service", "Value": service}]
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=_METRIC_NS, MetricName="IdleSignal", Dimensions=dims,
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold", TreatMissingData="ignore",
        AlarmActions=[policy_arn], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))

    before = {a["ActivityId"] for a in _activities(aas, resource_id)}
    cw.put_metric_data(Namespace=_METRIC_NS, MetricData=[
        {"MetricName": "IdleSignal", "Dimensions": dims, "Value": 5.0, "Unit": "Count"},
    ])

    def _new_activity():
        new = [a for a in _activities(aas, resource_id) if a["ActivityId"] not in before]
        return new, bool(new) and all(a["StatusCode"] == "Successful" for a in new)

    # The alarm evaluates one 60 s period after the datapoint lands, then the policy runs.
    done = _wait_for(_new_activity, "a successful scaling activity from the alarm's policy", 360)
    assert len(done) == 1, f"one breach gave {len(done)} scaling activities: {done!r}"
    assert done[0]["Description"] == "Setting desired count to 0.", (
        f"activity description is {done[0]['Description']!r}, expected one step down from 1 to 0"
    )
    assert done[0]["Cause"] == (
        f"monitor alarm {alarm} in state ALARM triggered policy {policy_name}"
    ), f"activity cause is {done[0]['Cause']!r}"

    svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert [s["desiredCount"] for s in svc] == [0], (
        f"the service's desiredCount reads {[s['desiredCount'] for s in svc]!r}, expected [0]"
    )

    def _action_items():
        items = cw.describe_alarm_history(
            AlarmName=alarm, HistoryItemType="Action", ScanBy="TimestampAscending"
        )["AlarmHistoryItems"]
        return items, bool(items)

    items = _wait_for(_action_items, "an Action item in the alarm history", 120)
    assert len(items) == 1, f"alarm history holds {len(items)} Action items: {items!r}"
    assert items[0]["HistorySummary"] == f"Successfully executed action {policy_arn}", (
        f"the alarm's action summary is {items[0]['HistorySummary']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
