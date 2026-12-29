"""promql-alarm-with-a-scaling-action-on-an-unaggregated-query-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'promql-alarm-with-a-scaling-action-on-an-unaggregated-query-rejected'
GROUP = 'alarm-actions'
SERVICES = ['application-autoscaling', 'cloudwatch']

# Never pulled: the service runs no task.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "bdd51ca1c73ff6018c13b69429acd65dc2e32428412525fcd8a1c9bfdc578818"
)
_DIM = "ecs:service:DesiredCount"
_SERIES = '{"sim2real.backlog.depth"}'
_REFUSAL = (
    "ValidationError",
    "PromQL query with Auto Scaling actions must produce a single time series. Aggregate each "
    "metric with sum(), avg(), min(), max() or count(). Aggregated expressions can be combined "
    "with arithmetic operators or with and, or, unless",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the alarm was expected to be refused but was saved: {result!r}")


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _drop_service(ecs, cluster: str, service: str, attempts: int) -> None:
    """Delete the service unless it is already gone, then wait ``attempts`` x 2 s for INACTIVE."""
    found = ecs.describe_services(cluster=cluster, services=[service])["services"]
    if not found or found[0]["status"] == "INACTIVE":
        return
    ecs.delete_service(cluster=cluster, service=service, force=True)
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": attempts}
    )


def _alarms(cw, name: str) -> list:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]


def _until_stored(ctx, cw, name: str) -> dict:
    """The metric alarm ``name`` once DescribeAlarms lists it, within a bounded wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 120.0)))
    while True:
        found = _alarms(cw, name)
        if found:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the saved alarm never appeared in DescribeAlarms: {found!r}")
        time.sleep(1)


def _promql(query: str) -> dict:
    return {"PromQLCriteria": {"Query": query, "PendingPeriod": 60, "RecoveryPeriod": 120}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PromQL alarm whose action is a step scaling policy must reduce to one series: CloudWatch
    refuses an unaggregated or grouped query on create and on update, and saves nothing, while the
    same query without the action and an avg() of it with the action are both stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Create_PromQL_Alarm.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    ecs_tags = [{"key": "sim2real", "value": CHECK}]
    cw_tags = [{"Key": "sim2real", "Value": CHECK}]

    cluster = ctx.unique_name("sim2real-xsvc-promqlc-")
    ecs.create_cluster(clusterName=cluster, tags=ecs_tags)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster),
                             "ClusterNotFoundException"))
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-promqltd-"), requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "memory": 64, "essential": True}],
        tags=ecs_tags,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-xsvc-promqls-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=task_def, desiredCount=0,
        launchType="EC2", tags=ecs_tags,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_service(ecs, cluster, service, 20),
                             "ServiceNotFoundException"))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(
        ServiceNamespace="ecs", ResourceId=resource_id, ScalableDimension=_DIM,
        MinCapacity=0, MaxCapacity=1,
    )
    drop_target = _teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace="ecs", ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException")
    ctx.on_cleanup(drop_target)
    policy_name = ctx.unique_name("sim2real-xsvc-promqlp-")
    policy_arn = aas.put_scaling_policy(
        PolicyName=policy_name, ServiceNamespace="ecs", ResourceId=resource_id,
        ScalableDimension=_DIM, PolicyType="StepScaling",
        StepScalingPolicyConfiguration={
            "AdjustmentType": "ChangeInCapacity", "Cooldown": 60,
            "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": 1}],
        },
    )["PolicyARN"]
    drop_policy = _teardown(lambda: aas.delete_scaling_policy(
        PolicyName=policy_name, ServiceNamespace="ecs", ResourceId=resource_id,
        ScalableDimension=_DIM), "ObjectNotFoundException")
    ctx.on_cleanup(drop_policy)
    assert re.fullmatch(
        rf"arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:scalingPolicy:"
        rf"[0-9a-f-]{{36}}:resource/ecs/{re.escape(resource_id)}:policyName/"
        rf"{re.escape(policy_name)}",
        policy_arn,
    ), f"the step scaling policy ARN has an unexpected form: {policy_arn!r}"

    unaggregated = f"{_SERIES} > 5"
    grouped = f'sum by ("host") ({_SERIES}) > 5'
    single = f"avg({_SERIES}) > 5"

    plain = ctx.unique_name("sim2real-xsvc-promql-plain-")
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[plain]))
    cw.put_metric_alarm(AlarmName=plain, EvaluationCriteria=_promql(unaggregated),
                        EvaluationInterval=60, Tags=cw_tags)
    saved = _until_stored(ctx, cw, plain)
    assert (saved["EvaluationCriteria"], saved["AlarmActions"]) == (_promql(unaggregated), []), (
        f"the action-free unaggregated alarm reads back as "
        f"{(saved.get('EvaluationCriteria'), saved.get('AlarmActions'))!r}"
    )

    for query in (unaggregated, grouped):
        refused = ctx.unique_name("sim2real-xsvc-promql-refused-")
        ctx.on_cleanup(lambda n=refused: cw.delete_alarms(AlarmNames=[n]))
        got = _refused(lambda n=refused, q=query: cw.put_metric_alarm(
            AlarmName=n, EvaluationCriteria=_promql(q), EvaluationInterval=60,
            AlarmActions=[policy_arn], Tags=cw_tags,
        ))
        assert got == _REFUSAL, f"creating the alarm on {query!r} with a scaling action gave {got!r}"
        assert _alarms(cw, refused) == [], f"the refused alarm on {query!r} was stored anyway"

    for query in (unaggregated, grouped):
        got = _refused(lambda q=query: cw.put_metric_alarm(
            AlarmName=plain, EvaluationCriteria=_promql(q), EvaluationInterval=60,
            AlarmActions=[policy_arn],
        ))
        assert got == _REFUSAL, f"updating the alarm to {query!r} with a scaling action gave {got!r}"
        kept = _alarms(cw, plain)
        assert [(a["EvaluationCriteria"], a["AlarmActions"]) for a in kept] == [
            (_promql(unaggregated), [])
        ], (
            f"after the refused update to {query!r} the alarm reads "
            f"{[(a.get('EvaluationCriteria'), a.get('AlarmActions')) for a in kept]!r}"
        )

    cw.put_metric_alarm(
        AlarmName=plain, EvaluationCriteria=_promql(single), EvaluationInterval=60,
        AlarmActions=[policy_arn],
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 120.0)))
    while True:
        now = [(a["EvaluationCriteria"], a["AlarmActions"]) for a in _alarms(cw, plain)]
        if now == [(_promql(single), [policy_arn])]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the aggregated alarm with the scaling action reads {now!r}, expected the avg() "
                f"query and exactly the step scaling policy as its action"
            )
        time.sleep(1)

    # Retire the scaling chain here, where a service drain may outlast the teardown budget.
    drop_policy()
    drop_target()
    left = ctx.time_left()
    _drop_service(ecs, cluster, service, 150 if left is None else max(1, int((left - 60.0) / 2)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
