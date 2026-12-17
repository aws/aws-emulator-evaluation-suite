"""high-resolution-cpu-policy-rejected-until-the-service-publishes-20-second-metrics."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "high-resolution-cpu-policy-rejected-until-the-service-publishes-20-second-metrics"
GROUP = "service-auto-scaling"
SERVICES = ["application-autoscaling", "ecs"]

_LABEL = "hires-policy"
# An AWS-published base image pinned by digest; the services run no task, so it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_TWENTY = {"metricConfigurations": [{"metricNames": ["CPUUtilization"], "resolutionSeconds": 20}]}
_DIMENSION = "ecs:service:DesiredCount"
_METRIC = "ECSServiceAverageCPUUtilizationHighResolution"
_NOT_ENABLED = ("ValidationException", "High-resolution metrics are not fully enabled on the ECS service.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but answered {answer!r}")


def _wait(ctx, read, done, what: str, cap_s: float = 300.0):
    """Read until ``done`` holds, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    end = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached; last read {last!r}")
        time.sleep(2)


def _deployments(ecs, cluster: str, service: str) -> list:
    out, token = [], None
    while True:
        kw = {"cluster": cluster, "service": service}
        if token:
            kw["nextToken"] = token
        page = ecs.list_service_deployments(**kw)
        out += page["serviceDeployments"]
        token = page.get("nextToken")
        if not token:
            return out


def _settled_revision(ctx, ecs, cluster: str, service: str, seen: set) -> dict:
    """The service revision of the first SUCCESSFUL deployment whose revision is not in ``seen``."""
    done = _wait(ctx, lambda: [d for d in _deployments(ecs, cluster, service)
                               if d["targetServiceRevisionArn"] not in seen],
                 lambda ds: any(d["status"] == "SUCCESSFUL" for d in ds),
                 f"a new deployment of {service} reaching SUCCESSFUL")
    arn = next(d["targetServiceRevisionArn"] for d in done if d["status"] == "SUCCESSFUL")
    return ecs.describe_service_revisions(serviceRevisionArns=[arn])["serviceRevisions"][0]


def _policy(resource: str) -> dict:
    return {
        "PolicyName": "cpu-20s", "ServiceNamespace": "ecs", "ResourceId": resource,
        "ScalableDimension": _DIMENSION, "PolicyType": "TargetTrackingScaling",
        "TargetTrackingScalingPolicyConfiguration": {
            "TargetValue": 50.0, "PredefinedMetricSpecification": {"PredefinedMetricType": _METRIC}},
    }


def _policies(aas, resource: str) -> list:
    pages = aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace="ecs", ResourceId=resource, ScalableDimension=_DIMENSION)
    return [p for page in pages for p in page["ScalingPolicies"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A 20-second CPU target tracking policy is refused for a service on the default 60-second
    metrics and accepted once its monitoring configuration, which only DescribeServiceRevisions
    returns, has deployed at 20 seconds.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/target-tracking-faster-auto-scaling.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    net = ctx.network()
    mark = [{"key": "sim2real", "value": _LABEL}]

    cluster = ctx.unique_name("sim2real-xsvc-hires-")
    ecs.create_cluster(clusterName=cluster, tags=mark)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    taskdef = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-hires-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512", tags=mark,
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "300"]}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _retire(arn=taskdef) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_retire)

    def _service(label: str, monitoring: dict | None) -> tuple:
        name = ctx.unique_name(f"sim2real-xsvc-hires-{label}-")
        kw = {"cluster": cluster, "serviceName": name, "taskDefinition": taskdef, "desiredCount": 0,
              "launchType": "FARGATE", "tags": mark,
              "networkConfiguration": {"awsvpcConfiguration": {
                  "subnets": net.subnet_ids[:2], "securityGroups": [net.security_group_id],
                  "assignPublicIp": "DISABLED"}}}
        if monitoring:
            kw["monitoring"] = monitoring
        created = ecs.create_service(**kw)["service"]

        def _drop(n=name) -> None:
            ecs.delete_service(cluster=cluster, service=n, force=True)
            ecs.get_waiter("services_inactive").wait(
                cluster=cluster, services=[n], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

        ctx.on_cleanup(_teardown(_drop, "ServiceNotFoundException"))
        resource = f"service/{cluster}/{name}"
        aas.register_scalable_target(ServiceNamespace="ecs", ResourceId=resource,
                                     ScalableDimension=_DIMENSION, MinCapacity=0, MaxCapacity=2)
        ctx.on_cleanup(_teardown(lambda r=resource: aas.deregister_scalable_target(
            ServiceNamespace="ecs", ResourceId=r, ScalableDimension=_DIMENSION),
            "ObjectNotFoundException"))
        return name, resource, created

    fast, fast_res, fast_made = _service("twenty", _TWENTY)
    slow, slow_res, slow_made = _service("sixty", None)
    assert "monitoring" not in fast_made, "CreateService echoed the monitoring configuration"
    assert "monitoring" not in slow_made, "CreateService returned a monitoring configuration"

    fast_rev = _settled_revision(ctx, ecs, cluster, fast, set())
    assert fast_rev.get("monitoring") == _TWENTY, (
        f"the 20 s service's revision reads monitoring {fast_rev.get('monitoring')!r}"
    )
    slow_rev = _settled_revision(ctx, ecs, cluster, slow, set())
    assert "monitoring" not in slow_rev, (
        f"the default service's revision reads monitoring {slow_rev.get('monitoring')!r}"
    )

    aas.put_scaling_policy(**_policy(fast_res))
    placed = _policies(aas, fast_res)
    assert [(p["PolicyName"], p["TargetTrackingScalingPolicyConfiguration"]
             ["PredefinedMetricSpecification"]["PredefinedMetricType"]) for p in placed] == [
        ("cpu-20s", _METRIC)], f"the 20 s service lists policies {[p['PolicyName'] for p in placed]!r}"
    assert len(placed[0]["Alarms"]) == 2, f"the policy drives {len(placed[0]['Alarms'])} alarms, expected 2"

    got = _refusal(lambda: aas.put_scaling_policy(**_policy(slow_res)))
    assert got == _NOT_ENABLED, f"a 20 s policy on a 60 s service gave {got!r}, expected {_NOT_ENABLED!r}"
    assert _policies(aas, slow_res) == [], "the refused policy was attached anyway"

    updated = ecs.update_service(cluster=cluster, service=slow, monitoring=_TWENTY)["service"]
    assert "monitoring" not in updated, "UpdateService echoed the monitoring configuration"
    moved = _settled_revision(ctx, ecs, cluster, slow, {slow_rev["serviceRevisionArn"]})
    assert moved.get("monitoring") == _TWENTY, f"the updated revision reads {moved.get('monitoring')!r}"

    for attempt in range(10):
        try:
            aas.put_scaling_policy(**_policy(slow_res))
            break
        except ClientError as exc:
            # The service's new resolution reaches Application Auto Scaling shortly after it deploys.
            err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if err != _NOT_ENABLED or attempt == 9:
                raise
            # poll-interval: exponential backoff while the deployed resolution propagates
            time.sleep(min(2 ** attempt, 20))
    names = [p["PolicyName"] for p in _policies(aas, slow_res)]
    assert names == ["cpu-20s"], f"after the update the service lists policies {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
