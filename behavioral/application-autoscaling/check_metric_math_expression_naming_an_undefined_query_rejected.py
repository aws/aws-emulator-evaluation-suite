"""metric-math-expression-naming-an-undefined-query-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-expression-naming-an-undefined-query-rejected"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
# Referenced by the task definition only: no container instance joins the cluster, so it is
# never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
# The alarm service's own refusal, relayed with that service's request id.
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_RELAYED = re.compile(
    r"^.*; Request ID: (?P<rid>[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}); Proxy: null\)$")
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the policy was accepted, expected a refusal: {result!r}")


def _drop_service(ecs, cluster: str, service: str) -> None:
    """Force-delete the service; the cluster delete waits out its draining."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException"):
            raise


def _drop_cluster(ctx, ecs, cluster: str, service: str) -> None:
    """Delete the cluster; while its deleted service still drains, wait for that service to go
    INACTIVE within the run's remaining time, then delete once more and let any error raise."""
    try:
        ecs.delete_cluster(cluster=cluster)
        return
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ClusterNotFoundException":
            return
        if code != "ClusterContainsServicesException":
            raise
    deadline = time.monotonic() + max((ctx.time_left() or 900.0) / 2, 0)
    while time.monotonic() < deadline:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if all(s["status"] == "INACTIVE" for s in found):
            break
        time.sleep(2)
    ecs.delete_cluster(cluster=cluster)


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failed:
        raise AssertionError(f"task definition delete reported failures: {failed!r}")


def _drop_policy(aas, cw, resource_id: str, name: str, alarms: list[str]) -> None:
    """Delete the policy, then delete any alarm it owned that is still listed."""
    try:
        aas.delete_scaling_policy(ServiceNamespace=_NS, ResourceId=resource_id,
                                  ScalableDimension=_DIM, PolicyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise
    if not alarms:
        return
    left = [a["AlarmName"] for a in cw.describe_alarms(AlarmNames=alarms)["MetricAlarms"]]
    if left:
        cw.delete_alarms(AlarmNames=left)


def _alarm_kinds(names: list[str], resource_id: str) -> list[str]:
    """The High/Low kind of each target-tracking alarm name, which embeds the resource id."""
    form = re.compile(rf"TargetTracking-{re.escape(resource_id)}-Alarm(High|Low)-{_UUID}")
    kinds = []
    for name in names:
        matched = form.fullmatch(name)
        assert matched, f"alarm name {name!r} is not in the target-tracking alarm form"
        kinds.append(matched[1])
    return sorted(kinds)


def _service_target(ctx, ecs, aas) -> tuple[str, str, str]:
    """An ECS service at desired count 0, registered as a scalable target.

    Returns (resource id, cluster, service).
    """
    cluster = ctx.unique_name("sim2real-behav-undef-")
    service = ctx.unique_name("sim2real-behav-undef-svc-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: _drop_cluster(ctx, ecs, cluster, service))
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-behav-undef-td-"), requiresCompatibilities=["EC2"],
        networkMode="bridge", tags=_ECS_TAGS,
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 32, "essential": True}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, task_def))
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                       desiredCount=0, launchType="EC2", tags=_ECS_TAGS)
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))
    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=2)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        "ObjectNotFoundException"))
    return resource_id, cluster, service


def _query(query_id: str, metric: str, cluster: str, service: str) -> dict:
    return {
        "Id": query_id,
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/ECS",
                "MetricName": metric,
                "Dimensions": [{"Name": "ClusterName", "Value": cluster},
                               {"Name": "ServiceName", "Value": service}],
            },
            "Stat": "Average",
        },
        "ReturnData": False,
    }


def _config(queries: list[dict], expression: str) -> dict:
    """A metric-math target: the given queries feed one returned expression."""
    returned = {"Id": "total", "Expression": expression, "ReturnData": True}
    return {"TargetValue": 70.0,
            "CustomizedMetricSpecification": {"Metrics": [*queries, returned]}}


def _stored(aas, resource_id: str, name: str) -> list[dict]:
    found: list[dict] = []
    for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyNames=[name]):
        found.extend(page["ScalingPolicies"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "concern:metrics", "plane:control")
def run(ctx) -> None:
    """A metric-math expression may name only queries the policy defines: one naming an undefined id
    is refused and stores nothing, while one over defined ids is stored and drives both alarms."""
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    resource_id, cluster, service = _service_target(ctx, ecs, aas)

    def put(name: str, cfg: dict) -> dict:
        return aas.put_scaling_policy(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyName=name, PolicyType="TargetTrackingScaling",
            TargetTrackingScalingPolicyConfiguration=cfg)

    refused_name = ctx.unique_name("sim2real-behav-undef-no-")
    ctx.on_cleanup(lambda: _drop_policy(aas, cw, resource_id, refused_name, []))
    refused_cfg = _config(
        [_query("cpu", "CPUUtilization", cluster, service),
         _query("mem", "MemoryUtilization", cluster, service)],
        "cpu / disk")
    code, message = _refused(lambda: put(refused_name, refused_cfg))
    assert code == "FailedResourceAccessException", f"the policy was refused with {code!r}"
    relayed = _RELAYED.match(message)
    assert relayed, f"the refusal does not end in the alarm service's request id: {message!r}"
    rid = relayed["rid"]
    expected = (
        f"Unable to create alarms for scaling policy {refused_name} due to reason: Error in "
        "expression 'total': ID 'disk' not found (Service: AmazonCloudWatch; Status Code: 400; "
        f"Error Code: ValidationException; Request ID: {rid}; Proxy: null) (Service: "
        "AmazonCloudWatch; Status Code: 400; Error Code: ValidationError; "
        f"Request ID: {rid}; Proxy: null)"
    )
    assert message == expected, f"refusal message was {message!r}"
    assert _stored(aas, resource_id, refused_name) == [], "the refused policy was stored"

    accepted_name = ctx.unique_name("sim2real-behav-undef-ok-")
    created = put(accepted_name, _config(
        [_query("cpu", "CPUUtilization", cluster, service),
         _query("mem", "MemoryUtilization", cluster, service)],
        "cpu / mem"))
    alarm_names = [a["AlarmName"] for a in created.get("Alarms", [])]
    ctx.on_cleanup(lambda: _drop_policy(aas, cw, resource_id, accepted_name, alarm_names))
    assert _alarm_kinds(alarm_names, resource_id) == ["High", "Low"], (
        f"the policy created alarms {alarm_names!r}, expected one high and one low")
    stored = _stored(aas, resource_id, accepted_name)
    assert len(stored) == 1, f"{len(stored)} policies stored under the accepted name"
    metrics = stored[0]["TargetTrackingScalingPolicyConfiguration"][
        "CustomizedMetricSpecification"]["Metrics"]
    assert [m["Id"] for m in metrics] == ["cpu", "mem", "total"], (
        f"stored query ids are {[m['Id'] for m in metrics]!r}")
    alarms = cw.describe_alarms(AlarmNames=alarm_names)["MetricAlarms"]
    for alarm in alarms:
        ids = [m["Id"] for m in alarm.get("Metrics", [])]
        assert sorted(ids) == ["cpu", "mem", "total"], f"an alarm watches query ids {ids!r}"
    assert len(alarms) == 2, f"{len(alarms)} of the policy's alarms could be read"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
