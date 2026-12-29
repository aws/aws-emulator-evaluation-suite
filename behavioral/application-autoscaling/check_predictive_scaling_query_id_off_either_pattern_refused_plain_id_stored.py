"""predictive-scaling-query-id-off-either-pattern-refused-plain-id-stored."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "predictive-scaling-query-id-off-either-pattern-refused-plain-id-stored"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A predictive policy's scaling query Id holding U+0001 fails the member's character range; one
    holding a tab passes it but fails the metric query Id pattern; neither stores a policy.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/construct-json-custom-metrics.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cluster, service, resource_id = _own_service_target(ctx, ecs, aas)
    dims = [{"Name": "ClusterName", "Value": cluster}, {"Name": "ServiceName", "Value": service}]

    def config(scaling_id: str) -> dict:
        def query(qid: str, metric: str, stat: str) -> dict:
            return {"Id": qid, "ReturnData": True, "MetricStat": {"Stat": stat, "Metric": {
                "Namespace": "AWS/ECS", "MetricName": metric, "Dimensions": dims}}}
        return {"Mode": "ForecastOnly", "MetricSpecifications": [{
            "TargetValue": 40.0,
            "CustomizedScalingMetricSpecification": {
                "MetricDataQueries": [query(scaling_id, "CPUUtilization", "Average")]},
            "CustomizedLoadMetricSpecification": {
                "MetricDataQueries": [query("load", "CPUUtilization", "Sum")]}}]}

    def scaling_ids(name: str) -> list[str]:
        found = _stored_once_visible(ctx, aas, resource_id, name)
        assert len(found) == 1, f"{len(found)} policies stored under an accepted name"
        spec = found[0]["PredictiveScalingPolicyConfiguration"]["MetricSpecifications"][0]
        return [q["Id"] for q in spec["CustomizedScalingMetricSpecification"]["MetricDataQueries"]]

    refused_name = ctx.unique_name("sim2real-aasq-ctl-")
    code, message = _refused(lambda: _put(ctx, aas, resource_id, refused_name, "PredictiveScaling",
                                          "PredictiveScalingPolicyConfiguration",
                                          config("scaling\u0001")))
    expected = (
        "1 validation error detected: Value at 'predictiveScalingPolicyConfiguration."
        "metricSpecifications.1.member.customizedScalingMetricSpecification.metricDataQueries.1."
        "member.id' failed to satisfy constraint: Member must satisfy regular expression pattern: "
        "[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDC00-\\uDBFF\\uDFFF\\r\\n\\t]*"
    )
    assert code == "ValidationException", f"an Id holding U+0001 was refused with {code!r}"
    assert message == expected, f"the refusal said {message!r}"
    assert _stored(aas, resource_id, refused_name) == [], "the refused policy was stored anyway"

    tab_name = ctx.unique_name("sim2real-aasq-tab-")
    code, message = _refused(lambda: _put(ctx, aas, resource_id, tab_name, "PredictiveScaling",
                                          "PredictiveScalingPolicyConfiguration",
                                          config("scaling\tq")))
    request_id = _forwarded_request_id(message)
    expected = (
        "The value for parameter MetricDataQueries.member.1.Id is not matching the expected "
        "pattern ^[a-z][a-zA-Z0-9_]*$.\n (Service: AmazonCloudWatch; Status Code: 400; "
        f"Error Code: ValidationError; Request ID: {request_id}; Proxy: null)"
    )
    assert code == "ValidationException", f"an Id holding a tab was refused with {code!r}"
    assert message == expected, f"the refusal said {message!r}"
    assert _stored(aas, resource_id, tab_name) == [], "the tab-Id policy was stored anyway"

    plain_name = ctx.unique_name("sim2real-aasq-ok-")
    _put(ctx, aas, resource_id, plain_name, "PredictiveScaling",
         "PredictiveScalingPolicyConfiguration", config("scaling_q"))
    ids = scaling_ids(plain_name)
    assert ids == ["scaling_q"], f"the plain Id was stored as {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
