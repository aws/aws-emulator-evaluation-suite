"""metric-math-metric-name-over-255-characters-refused-at-255-alarmed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-metric-name-over-255-characters-refused-at-255-alarmed"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_BASE_IMAGE = (
    "public.ecr.aws/lambda/python:3.12@sha256:"
    "238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7"
)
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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, not refused: {answer!r}")


def _drop_cluster(ecs, cluster: str) -> None:
    """A cluster is deletable once its deleted service has drained; retry that, bounded."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "ClusterContainsServicesException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _drop_task_family(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failed:
        raise AssertionError(f"task definition delete reported failures {failed!r}")


def _own_service_target(ctx, ecs, aas) -> tuple[str, str, str]:
    """An empty ECS service of the check's own, registered as a 0..2 scalable target."""
    cluster = ctx.unique_name("sim2real-aasq-cl-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))
    family = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-aasq-td-"), requiresCompatibilities=["EC2"],
        networkMode="bridge", tags=_ECS_TAGS,
        containerDefinitions=[{"name": "idle", "image": _BASE_IMAGE, "memory": 64,
                                "essential": True}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_family(ecs, family))
    service = ctx.unique_name("sim2real-aasq-svc-")
    # Desired count 0 on a cluster with no container instances: no task is ever placed.
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=family,
                       desiredCount=0, launchType="EC2", tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(
        lambda: ecs.delete_service(cluster=cluster, service=service, force=True),
        "ServiceNotFoundException", "ServiceNotActiveException"))
    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=2)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))
    return cluster, service, resource_id


def _stored(aas, resource_id: str, name: str) -> list[dict]:
    """The policies of this target named ``name``, read across every page."""
    found: list[dict] = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyNames=[name]):
        found.extend(page["ScalingPolicies"])
    return found


def _stored_once_visible(ctx, aas, resource_id: str, name: str) -> list[dict]:
    """The accepted policy named ``name``, read until it is visible within a bounded wait."""
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 120.0) - 30.0))
    while True:
        found = _stored(aas, resource_id, name)
        if found or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _put(ctx, aas, resource_id: str, name: str, policy_type: str, key: str, cfg: dict) -> dict:
    """PutScalingPolicy, with the policy's delete registered before the call can store it."""
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                                          ScalableDimension=_DIM, PolicyName=name),
        "ObjectNotFoundException"))
    return aas.put_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                                  ScalableDimension=_DIM, PolicyName=name,
                                  PolicyType=policy_type, **{key: cfg})


def _alarm_queries(ctx, cw, names: list[str]) -> list[dict]:
    """The metric queries of the named alarms, once every one of them is readable."""
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 120.0) - 30.0))
    while True:
        alarms: list[dict] = []
        for page in cw.get_paginator("describe_alarms").paginate(AlarmNames=names):
            alarms.extend(page["MetricAlarms"])
        if alarms and {a["AlarmName"] for a in alarms} == set(names):
            return [q for a in alarms for q in a.get("Metrics", [])]
        if time.monotonic() > deadline:
            raise AssertionError(f"alarms {len(names)} named by the policy, {len(alarms)} readable")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A metric-math query naming a 256-character metric is refused and stores no policy, while a
    255-character name is stored as sent and is the metric the policy's alarms evaluate.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_TargetTrackingMetric.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    cluster, _service, resource_id = _own_service_target(ctx, ecs, aas)

    def config(metric_name: str) -> dict:
        query = {"Id": "m1", "ReturnData": True, "MetricStat": {"Stat": "Average", "Metric": {
            "MetricName": metric_name, "Namespace": "Sim2Real/QueueProbe",
            "Dimensions": [{"Name": "ClusterName", "Value": cluster}]}}}
        return {"TargetValue": 25.0, "CustomizedMetricSpecification": {"Metrics": [query]}}

    too_long = "Q" * 256
    refused_name = ctx.unique_name("sim2real-aasq-long-")
    code, message = _refused(lambda: _put(ctx, aas, resource_id, refused_name,
                                          "TargetTrackingScaling",
                                          "TargetTrackingScalingPolicyConfiguration",
                                          config(too_long)))
    expected = (
        f"1 validation error detected: Value '{too_long}' at "
        "'targetTrackingScalingPolicyConfiguration.customizedMetricSpecification.metrics.1."
        "member.metricStat.metric.metricName' failed to satisfy constraint: "
        "Member must have length less than or equal to 255"
    )
    assert code == "ValidationException", f"a 256-character metric name was refused with {code!r}"
    assert message == expected, f"the refusal said {message!r}"
    assert _stored(aas, resource_id, refused_name) == [], "the refused policy was stored anyway"

    at_limit = "Q" * 255
    kept_name = ctx.unique_name("sim2real-aasq-max-")
    _put(ctx, aas, resource_id, kept_name, "TargetTrackingScaling",
         "TargetTrackingScalingPolicyConfiguration", config(at_limit))
    stored = _stored_once_visible(ctx, aas, resource_id, kept_name)
    assert len(stored) == 1, f"{len(stored)} policies stored under the accepted name"
    queries = stored[0]["TargetTrackingScalingPolicyConfiguration"][
        "CustomizedMetricSpecification"]["Metrics"]
    names = [q["MetricStat"]["Metric"]["MetricName"] for q in queries]
    assert names == [at_limit], f"stored metric names have lengths {[len(n) for n in names]!r}"

    alarm_names = [a["AlarmName"] for a in stored[0].get("Alarms", [])]
    assert alarm_names, "the accepted target tracking policy names no alarms"
    alarm_metrics = {q["MetricStat"]["Metric"]["MetricName"]
                     for q in _alarm_queries(ctx, cw, alarm_names) if "MetricStat" in q}
    assert alarm_metrics == {at_limit}, (
        f"the alarms evaluate metric names of lengths {sorted(len(n) for n in alarm_metrics)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
