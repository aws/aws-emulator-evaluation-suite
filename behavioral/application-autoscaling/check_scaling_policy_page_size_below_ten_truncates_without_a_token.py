"""scaling-policy-page-size-below-ten-truncates-without-a-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-policy-page-size-below-ten-truncates-without-a-token"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NS = "ecs"
_DIM = "ecs:service:DesiredCount"
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]
_POLICIES = 3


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


def _retire_service(ecs, cluster: str, service: str) -> None:
    """Delete the service and wait until ECS reports it INACTIVE, so the cluster can go."""
    ecs.delete_service(cluster=cluster, service=service, force=True)
    deadline = time.monotonic() + 40
    while True:
        found = ecs.describe_services(cluster=cluster, services=[service])["services"]
        if all(s["status"] == "INACTIVE" for s in found):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service still {[s['status'] for s in found]!r} after 40 s")
        time.sleep(2)


def _retire_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _idle_service(ctx, ecs) -> str:
    """An EC2-launch service at desired count 0 on a cluster with no instances; its resource id."""
    cluster = ctx.unique_name("sim2real-aas-page-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    family = ctx.unique_name("sim2real-aas-page-td-")
    task_def = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
                               "memory": 32, "essential": True}],
        tags=_ECS_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-aas-page-svc-")
    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                       desiredCount=0, launchType="EC2", tags=_ECS_TAGS)
    ctx.on_cleanup(_teardown(lambda: _retire_service(ecs, cluster, service),
                             "ServiceNotFoundException", "ClusterNotFoundException"))
    return f"service/{cluster}/{service}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeScalingPolicies answers a MaxResults below its ten-policy page with that many
    policies and no NextToken, so the target's other policies are not reachable; 0 lists none.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScalingPolicies.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")
    resource_id = _idle_service(ctx, ecs)

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=1)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        "ObjectNotFoundException"))

    names = set()
    for i in range(_POLICIES):
        name = f"step-{i}"
        aas.put_scaling_policy(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
            PolicyName=name, PolicyType="StepScaling",
            StepScalingPolicyConfiguration={
                "AdjustmentType": "ExactCapacity",
                "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": i % 2}],
            })
        ctx.on_cleanup(_teardown(
            lambda n=name: aas.delete_scaling_policy(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                PolicyName=n),
            "ObjectNotFoundException"))
        names.add(name)

    def _names(**extra) -> tuple:
        page = aas.describe_scaling_policies(ServiceNamespace=_NS, ResourceId=resource_id, **extra)
        return [p["PolicyName"] for p in page["ScalingPolicies"]], "NextToken" in page

    deadline = time.monotonic() + 30
    whole, whole_token = _names()
    while set(whole) != names and time.monotonic() < deadline:
        time.sleep(2)
        whole, whole_token = _names()
    assert sorted(whole) == sorted(names) and not whole_token, (
        f"the default page listed {sorted(whole)!r} with NextToken "
        f"{'present' if whole_token else 'absent'}; expected all of {sorted(names)!r} and no token")

    two, two_token = _names(MaxResults=2)
    assert len(two) == 2 and set(two) <= names and not two_token, (
        f"MaxResults=2 over {_POLICIES} policies listed {two!r} with NextToken "
        f"{'present' if two_token else 'absent'}; expected two of {sorted(names)!r} and no token")

    one, one_token = _names(MaxResults=1)
    assert len(one) == 1 and set(one) <= names and not one_token, (
        f"MaxResults=1 listed {one!r} with NextToken {'present' if one_token else 'absent'}; "
        f"expected one of {sorted(names)!r} and no token")

    none, none_token = _names(MaxResults=0)
    assert none == [] and not none_token, (
        f"MaxResults=0 listed {none!r} with NextToken {'present' if none_token else 'absent'}; "
        f"expected an empty page and no token")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
