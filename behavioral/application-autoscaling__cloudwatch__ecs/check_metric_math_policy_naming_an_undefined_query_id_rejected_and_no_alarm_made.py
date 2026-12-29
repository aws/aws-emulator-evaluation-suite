"""metric-math-policy-naming-an-undefined-query-id-rejected-and-no-alarm-made."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-policy-naming-an-undefined-query-id-rejected-and-no-alarm-made"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling", "cloudwatch", "ecs"]

_DIMENSION = "ecs:service:DesiredCount"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-f-]{36};")


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A target tracking policy whose returned expression names a query id no query defines is
    refused with FailedResourceAccessException, stores no policy and leaves no alarm in CloudWatch; the same
    policy naming the defined id is accepted and makes its two alarms.
    """
    aas = ctx.client("application-autoscaling")
    cw = ctx.client("cloudwatch")
    cluster, service = _idle_service(ctx)
    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(ServiceNamespace="ecs", ResourceId=resource_id,
                                 ScalableDimension=_DIMENSION, MinCapacity=0, MaxCapacity=2)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace="ecs", ResourceId=resource_id, ScalableDimension=_DIMENSION),
        "ObjectNotFoundException"))
    dims = [{"Name": "ClusterName", "Value": cluster}, {"Name": "ServiceName", "Value": service}]

    def config(expression):
        return {"TargetValue": 40.0, "CustomizedMetricSpecification": {"Metrics": [
            {"Id": "cpu", "MetricStat": {"Metric": {"Namespace": "AWS/ECS", "MetricName": "CPUUtilization",
                                                    "Dimensions": dims}, "Stat": "Average"},
             "ReturnData": False},
            {"Id": "tripled", "Expression": expression, "ReturnData": True}]}}

    def put(name, expression):
        return aas.put_scaling_policy(
            PolicyName=name, ServiceNamespace="ecs", ResourceId=resource_id,
            ScalableDimension=_DIMENSION, PolicyType="TargetTrackingScaling",
            TargetTrackingScalingPolicyConfiguration=config(expression))

    def drop(name):
        return _teardown(lambda: aas.delete_scaling_policy(
            PolicyName=name, ServiceNamespace="ecs", ResourceId=resource_id,
            ScalableDimension=_DIMENSION), "ObjectNotFoundException")

    refused = ctx.unique_name("sim2real-behav-aas-undef-")
    ctx.on_cleanup(drop(refused))  # registered first: an unexpected acceptance must not leak
    code, message = _refusal(lambda: put(refused, "cpuz * 3"))
    assert code == "FailedResourceAccessException", (
        f"an expression naming an undefined id was refused with {code!r}: {message!r}"
    )
    cause = ("Error in expression 'tripled': ID 'cpuz' not found (Service: AmazonCloudWatch; Status Code: 400; "
             "Error Code: ValidationException; Request ID: <id>; Proxy: null)")
    expected = (f"Unable to create alarms for scaling policy {refused} due to reason: {cause} "
                "(Service: AmazonCloudWatch; Status Code: 400; Error Code: ValidationError; "
                "Request ID: <id>; Proxy: null)")
    # each request id differs per call; everything else is compared whole
    assert _REQUEST_ID.sub("Request ID: <id>;", message or "") == expected, f"the refusal reads {message!r}"
    stored = aas.describe_scaling_policies(ServiceNamespace="ecs", ResourceId=resource_id,
                                           ScalableDimension=_DIMENSION)["ScalingPolicies"]
    assert stored == [], f"the refused put stored {[p['PolicyName'] for p in stored]!r}"
    prefix = f"TargetTracking-{resource_id}-"
    made = cw.describe_alarms(AlarmNamePrefix=prefix)["MetricAlarms"]
    assert made == [], f"the refused put left alarms {[a['AlarmName'] for a in made]!r}"

    accepted = ctx.unique_name("sim2real-behav-aas-defd-")
    ok = put(accepted, "cpu * 3")
    ctx.on_cleanup(drop(accepted))
    names = sorted(a["AlarmName"] for a in ok["Alarms"])
    assert len(names) == 2, f"the accepted policy reported {len(names)} alarms, expected 2"
    seen = _until(ctx, lambda: cw.describe_alarms(AlarmNamePrefix=prefix)["MetricAlarms"],
                  lambda found: len(found) == 2, "the accepted policy's alarms visible in CloudWatch")
    assert sorted(a["AlarmName"] for a in seen) == names, (
        f"CloudWatch holds {sorted(a['AlarmName'] for a in seen)!r} under the target's prefix"
    )


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the put to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap_s=120.0):
    """Re-read until ``done`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    seen = read()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {cap:.0f}s; last read {seen!r}")
        time.sleep(2.0)
        seen = read()
    return seen


def _drop_cluster(ecs, cluster):
    """Delete the cluster once its force-deleted service has drained, a bounded number of tries."""
    for attempt in range(10):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "ClusterContainsServicesException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))


def _drop_task_definition(ecs, arn):
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _idle_service(ctx):
    """An ECS service at desired count 0 on a cluster with no capacity: nothing is ever placed."""
    ecs = ctx.client("ecs")
    label = [{"key": "sim2real", "value": "aas-undefined-query-id"}]
    cluster = ctx.unique_name("sim2real-behav-aas-uq-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))
    arn = ecs.register_task_definition(
        family=cluster, requiresCompatibilities=["EC2"], networkMode="host",
        containerDefinitions=[{"name": "never-placed", "essential": True, "cpu": 32, "memory": 96,
                               "image": "public.ecr.aws/amazonlinux/amazonlinux:2023"}],
        tags=label)["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, arn))
    service = ctx.unique_name("sim2real-behav-aas-uqsvc-")
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=arn, desiredCount=0,
                       launchType="EC2", tags=label)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_service(cluster=cluster, service=service, force=True),
                             "ServiceNotFoundException"))
    return cluster, service


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
