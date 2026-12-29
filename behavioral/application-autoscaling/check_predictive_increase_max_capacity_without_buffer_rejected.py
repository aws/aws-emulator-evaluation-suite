"""predictive-increase-max-capacity-without-buffer-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "predictive-increase-max-capacity-without-buffer-rejected"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "e21d9648cbc2158506b0f7568656266afcdc76d9cc2d122b4161ac5f3c549f89")
_METRICS = [{"TargetValue": 50.0,
             "PredefinedMetricPairSpecification": {"PredefinedMetricType": "ECSServiceCPUUtilization"}}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _swallow(undo, *missing):
    """A teardown that tolerates only the resource's own not-found codes."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _drop_service(ecs, cluster, service):
    """Delete the idle service and wait until ECS reports it INACTIVE, so the cluster can go."""
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ClusterNotFoundException"):
            raise
        return
    deadline = time.monotonic() + 120
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {found[0]['status']!r} after 120s of deletion")
        time.sleep(2)


def _drop_task_definition(ecs, arn):
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _policies(aas, resource_id, *names):
    pages = aas.get_paginator("describe_scaling_policies").paginate(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM, PolicyNames=list(names))
    return [p for page in pages for p in page["ScalingPolicies"]]


def _stored_once(aas, resource_id, name):
    """Poll the scoped listing until the written policy shows, for at most about 40 s."""
    for _ in range(20):
        found = _policies(aas, resource_id, name)
        if found:
            return found
        time.sleep(2)
    raise AssertionError("the accepted policy never appeared in DescribeScalingPolicies")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A predictive policy with MaxCapacityBreachBehavior IncreaseMaxCapacity and no MaxCapacityBuffer
    is refused ValidationException and stores nothing; the same policy with a buffer is stored with it.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/aas-create-predictive-scaling-policy.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    label = [{"key": "sim2real", "value": CHECK}]

    cluster = ctx.unique_name("sim2real-aas-pbuf-")
    ecs.create_cluster(clusterName=cluster, tags=label)
    ctx.on_cleanup(_swallow(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))

    task_arn = ecs.register_task_definition(
        family=cluster, networkMode="bridge", requiresCompatibilities=["EC2"], tags=label,
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "memory": 64, "essential": True,
                               "command": ["true"]}])["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=task_arn: _drop_task_definition(ecs, a))

    service = ctx.unique_name("sim2real-aas-pbuf-svc-")
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_arn,
                       desiredCount=0, launchType="EC2", tags=label)
    ctx.on_cleanup(lambda c=cluster, s=service: _drop_service(ecs, c, s))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=1)
    ctx.on_cleanup(_swallow(lambda r=resource_id: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM), "ObjectNotFoundException"))

    kept = ctx.unique_name("sim2real-pbuf-")
    refused = ctx.unique_name("sim2real-pbuf-bad-")
    for n in (kept, refused):
        ctx.on_cleanup(_swallow(lambda r=resource_id, n=n: aas.delete_scaling_policy(
            PolicyName=n, ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
            "ObjectNotFoundException"))

    def put(name, config):
        return aas.put_scaling_policy(
            PolicyName=name, ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyType="PredictiveScaling", PredictiveScalingPolicyConfiguration=config)

    base = {"MetricSpecifications": _METRICS, "Mode": "ForecastOnly",
            "MaxCapacityBreachBehavior": "IncreaseMaxCapacity"}
    put(kept, {**base, "MaxCapacityBuffer": 10})
    stored = _stored_once(aas, resource_id, kept)
    assert len(stored) == 1, f"expected the policy with a buffer to be stored once, read {stored!r}"
    config = stored[0]["PredictiveScalingPolicyConfiguration"]
    got = (stored[0]["PolicyType"], config.get("MaxCapacityBreachBehavior"), config.get("MaxCapacityBuffer"))
    assert got == ("PredictiveScaling", "IncreaseMaxCapacity", 10), (
        f"stored policy reads {got!r}, expected ('PredictiveScaling', 'IncreaseMaxCapacity', 10)")

    code, message = _refusal(lambda: put(refused, base))
    expected = "You must specify MaxCapacityBuffer when using IncreaseMaxCapacity."
    assert (code, message) == ("ValidationException", expected), (
        f"IncreaseMaxCapacity without a buffer was refused with {(code, message)!r}, "
        f"expected {('ValidationException', expected)!r}")
    # One listing naming both policies: the visible accepted policy is the control for the refused one's absence.
    listed = sorted(p["PolicyName"] for p in _policies(aas, resource_id, refused, kept))
    assert listed == [kept], f"a listing of the refused and the accepted policy read {listed!r}, expected [{kept!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
