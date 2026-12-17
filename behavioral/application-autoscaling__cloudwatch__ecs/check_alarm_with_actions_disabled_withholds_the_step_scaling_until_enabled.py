"""alarm-with-actions-disabled-withholds-the-step-scaling-until-enabled."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'alarm-with-actions-disabled-withholds-the-step-scaling-until-enabled'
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


def _seen_over(observe, window_s: float) -> list:
    """Everything ``observe()`` returns over ``window_s`` seconds, so a late arrival is quoted."""
    deadline = time.monotonic() + window_s
    seen: list = []
    while True:
        seen.extend(x for x in observe() if x not in seen)
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _alarm_state(cw, alarm: str):
    alarms = cw.describe_alarms(AlarmNames=[alarm], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    states = [a["StateValue"] for a in alarms]
    return states, states == ["ALARM"]


def _breach(cw, service: str) -> None:
    cw.put_metric_data(Namespace=_METRIC_NS, MetricData=[{
        "MetricName": "IdleSignal", "Dimensions": [{"Name": "Service", "Value": service}],
        "Value": 5.0, "Unit": "Count",
    }])


@tags("axis:negative-delivery", "cap:c4", "concern:metrics", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """An alarm with actions disabled reaches ALARM without running its step scaling policy; once
    EnableAlarmActions is called, the next transition to ALARM runs it and scales the service.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DisableAlarmActions.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-actions.html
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
    policy_arn = aas.put_scaling_policy(
        PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_DIM, PolicyType="StepScaling",
        StepScalingPolicyConfiguration={
            "AdjustmentType": "ChangeInCapacity",
            "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": -1}],
            "Cooldown": 0,
            "MetricAggregationType": "Maximum",
        },
    )["PolicyARN"]
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(
            PolicyName=policy_name, ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=_DIM),
        "ObjectNotFoundException",
    ))

    alarm = ctx.unique_name("sim2real-xsvc-muted-")
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace=_METRIC_NS, MetricName="IdleSignal",
        Dimensions=[{"Name": "Service", "Value": service}], Statistic="Maximum", Period=60,
        EvaluationPeriods=1, Threshold=1.0, ComparisonOperator="GreaterThanOrEqualToThreshold",
        TreatMissingData="ignore", ActionsEnabled=False, AlarmActions=[policy_arn],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[alarm]))

    before = {a["ActivityId"] for a in _activities(aas, resource_id)}
    _breach(cw, service)
    # The alarm evaluates one 60 s period after the datapoint lands.
    _wait_for(lambda: _alarm_state(cw, alarm), "the muted alarm entering ALARM", 360)

    # Actions run on the transition, which has happened: hold to see that none follows it.
    stray = _seen_over(
        lambda: [a for a in _activities(aas, resource_id) if a["ActivityId"] not in before], 30
    )
    assert stray == [], f"a muted alarm's transition still scaled the service: {stray!r}"
    muted_items = cw.describe_alarm_history(
        AlarmName=alarm, HistoryItemType="Action")["AlarmHistoryItems"]
    assert muted_items == [], f"a muted alarm logged {len(muted_items)} actions: {muted_items!r}"
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert [s["desiredCount"] for s in svc] == [1], (
        f"desiredCount reads {[s['desiredCount'] for s in svc]!r} while actions are off, expected [1]"
    )

    cw.enable_alarm_actions(AlarmNames=[alarm])
    enabled = cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"]
    assert [a["ActionsEnabled"] for a in enabled] == [True], (
        f"ActionsEnabled reads {[a['ActionsEnabled'] for a in enabled]!r} after EnableAlarmActions"
    )
    cw.set_alarm_state(AlarmName=alarm, StateValue="OK", StateReason="rearm after enabling actions")
    _breach(cw, service)

    def _new_activity():
        new = [a for a in _activities(aas, resource_id) if a["ActivityId"] not in before]
        return new, bool(new) and all(a["StatusCode"] == "Successful" for a in new)

    done = _wait_for(_new_activity, "the step scaling activity after actions were enabled", 360)
    assert [a["Description"] for a in done] == ["Setting desired count to 0."], (
        f"enabling actions gave the activities {done!r}, expected one step down from 1 to 0"
    )
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"]
    assert [s["desiredCount"] for s in svc] == [0], (
        f"desiredCount reads {[s['desiredCount'] for s in svc]!r} after the enabled alarm fired"
    )
    def _action_items():
        found = cw.describe_alarm_history(
            AlarmName=alarm, HistoryItemType="Action")["AlarmHistoryItems"]
        return found, bool(found)

    items = _wait_for(_action_items, "an Action item once actions were enabled", 120)
    assert [i["HistorySummary"] for i in items] == [f"Successfully executed action {policy_arn}"], (
        f"the alarm history's actions are {[i['HistorySummary'] for i in items]!r}, expected one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
