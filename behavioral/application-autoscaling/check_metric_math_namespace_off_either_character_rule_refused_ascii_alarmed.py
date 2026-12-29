"""metric-math-namespace-off-either-character-rule-refused-ascii-alarmed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-namespace-off-either-character-rule-refused-ascii-alarmed"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_BASE_IMAGE = (
    "public.ecr.aws/lambda/python:3.12@sha256:"
    "238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7"
)
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


_REQUEST_ID = re.compile(r"Request ID: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12});")


def _forwarded_request_id(message: str) -> str:
    """The CloudWatch request id a forwarded refusal quotes; it differs on every call."""
    found = _REQUEST_ID.findall(message)
    assert len(found) == 1, f"the refusal quotes {len(found)} CloudWatch request ids: {message!r}"
    return found[0]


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
    """A metric-math namespace holding U+0001 fails the member's character range, one holding a tab
    fails alarm creation, and neither stores a policy; a plain namespace is stored and alarmed.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/application-auto-scaling-target-tracking-metric-math.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    cluster, _service, resource_id = _own_service_target(ctx, ecs, aas)

    def config(namespace: str) -> dict:
        query = {"Id": "m1", "ReturnData": True, "MetricStat": {"Stat": "Average", "Metric": {
            "MetricName": "QueueDepth", "Namespace": namespace,
            "Dimensions": [{"Name": "ClusterName", "Value": cluster}]}}}
        return {"TargetValue": 25.0, "CustomizedMetricSpecification": {"Metrics": [query]}}

    refused_name = ctx.unique_name("sim2real-aasq-ctl-")
    code, message = _refused(lambda: _put(ctx, aas, resource_id, refused_name,
                                          "TargetTrackingScaling",
                                          "TargetTrackingScalingPolicyConfiguration",
                                          config("Sim2Real/Queue\u0001")))
    expected = (
        "1 validation error detected: Value at 'targetTrackingScalingPolicyConfiguration."
        "customizedMetricSpecification.metrics.1.member.metricStat.metric.namespace' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDC00-\\uDBFF\\uDFFF\\r\\n\\t]*"
    )
    assert code == "ValidationException", f"a namespace holding U+0001 was refused with {code!r}"
    assert message == expected, f"the refusal said {message!r}"
    assert _stored(aas, resource_id, refused_name) == [], "the refused policy was stored anyway"

    tab_name = ctx.unique_name("sim2real-aasq-tab-")
    code, message = _refused(lambda: _put(ctx, aas, resource_id, tab_name,
                                          "TargetTrackingScaling",
                                          "TargetTrackingScalingPolicyConfiguration",
                                          config("Sim2Real/Queue\tDepth")))
    request_id = _forwarded_request_id(message)
    expected = (
        f"Unable to create alarms for scaling policy {tab_name} due to reason: Namespace must not "
        "contain Non-ASCII characters. (Service: AmazonCloudWatch; Status Code: 400; "
        f"Error Code: ValidationError; Request ID: {request_id}; Proxy: null)"
    )
    assert code == "FailedResourceAccessException", f"a tab namespace was refused with {code!r}"
    assert message == expected, f"the refusal said {message!r}"
    assert _stored(aas, resource_id, tab_name) == [], "the tab-namespace policy was stored anyway"

    plain_namespace = "Sim2Real/QueueDepth"
    kept_name = ctx.unique_name("sim2real-aasq-ok-")
    _put(ctx, aas, resource_id, kept_name, "TargetTrackingScaling",
         "TargetTrackingScalingPolicyConfiguration", config(plain_namespace))
    stored = _stored_once_visible(ctx, aas, resource_id, kept_name)
    assert len(stored) == 1, f"{len(stored)} policies stored under the accepted name"
    queries = stored[0]["TargetTrackingScalingPolicyConfiguration"][
        "CustomizedMetricSpecification"]["Metrics"]
    namespaces = [q["MetricStat"]["Metric"]["Namespace"] for q in queries]
    assert namespaces == [plain_namespace], f"the stored namespaces are {namespaces!r}"

    alarm_names = [a["AlarmName"] for a in stored[0].get("Alarms", [])]
    assert alarm_names, "the accepted target tracking policy names no alarms"
    alarm_namespaces = {q["MetricStat"]["Metric"]["Namespace"]
                        for q in _alarm_queries(ctx, cw, alarm_names) if "MetricStat" in q}
    assert alarm_namespaces == {plain_namespace}, f"the alarms evaluate {sorted(alarm_namespaces)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
