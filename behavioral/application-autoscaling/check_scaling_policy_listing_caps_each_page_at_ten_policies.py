"""scaling-policy-listing-caps-each-page-at-ten-policies."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-policy-listing-caps-each-page-at-ten-policies"
GROUP = "scaling-policies"
SERVICES = ["application-autoscaling"]

_NAMESPACE = "ecs"
_DIMENSION = "ecs:service:DesiredCount"
_POLICY_COUNT = 11
_TAGS = [{"key": "sim2real", "value": CHECK}]


def _retire_task_definition(ecs, arn):
    try:
        ecs.deregister_task_definition(taskDefinition=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClientException":
            raise
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _remove_service(ecs, cluster, service):
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
            "ServiceNotFoundException", "ServiceNotActiveException"
        ):
            raise


def _remove_cluster(ecs, cluster):
    """A just-deleted service keeps the cluster busy while it drains; back off, bounded."""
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
            time.sleep(min(2 ** attempt, 10))


def _drop_target(aas, resource_id):
    try:
        aas.deregister_scalable_target(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise


def _listing(aas, resource_id, **extra):
    return aas.describe_scaling_policies(
        ServiceNamespace=_NAMESPACE, ResourceId=resource_id, **extra
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeScalingPolicies holds at most 10 policies a page: eleven list as ten plus a NextToken,
    then the eleventh, both by default and when MaxResults asks for 50.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScalingPolicies.html
    """
    ecs = ctx.client("ecs")
    aas = ctx.client("application-autoscaling")

    # An EC2-launch-type service on a cluster with no container instances places no task.
    cluster = ctx.unique_name("sim2real-aas-polpage-")
    ecs.create_cluster(clusterName=cluster, tags=_TAGS)
    ctx.on_cleanup(lambda: _remove_cluster(ecs, cluster))
    task_def = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-aas-polpage-"),
        requiresCompatibilities=["EC2"],
        networkMode="bridge",
        containerDefinitions=[{
            "name": "placeholder",
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "memory": 64,
            "essential": True,
        }],
        tags=_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def))
    service = ctx.unique_name("sim2real-aas-polpage-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=task_def, desiredCount=0,
        launchType="EC2", tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_service(ecs, cluster, service))

    resource_id = f"service/{cluster}/{service}"
    aas.register_scalable_target(
        ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
        MinCapacity=0, MaxCapacity=2,
    )
    ctx.on_cleanup(lambda: _drop_target(aas, resource_id))

    names = set()
    for i in range(_POLICY_COUNT):
        name = f"step-out-{i:02d}"
        aas.put_scaling_policy(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
            PolicyName=name, PolicyType="StepScaling",
            StepScalingPolicyConfiguration={
                "AdjustmentType": "ChangeInCapacity",
                "Cooldown": 60 + i,
                "StepAdjustments": [{"MetricIntervalLowerBound": 0.0, "ScalingAdjustment": 1}],
            },
        )
        names.add(name)

    first = _listing(aas, resource_id)
    token = first.get("NextToken")
    assert len(first["ScalingPolicies"]) == 10 and token, (
        f"the default page held {len(first['ScalingPolicies'])} policies with NextToken "
        f"{'present' if token else 'absent'}; eleven policies page as ten plus a token"
    )
    rest = _listing(aas, resource_id, NextToken=token)
    assert len(rest["ScalingPolicies"]) == 1 and not rest.get("NextToken"), (
        f"the continued page held {len(rest['ScalingPolicies'])} policies with NextToken "
        f"{'present' if rest.get('NextToken') else 'absent'}; the last policy ends the listing"
    )
    listed = [p["PolicyName"] for page in (first, rest) for p in page["ScalingPolicies"]]
    assert sorted(listed) == sorted(names), (
        f"the two pages listed {sorted(listed)!r}, expected each of {sorted(names)!r} once"
    )

    wide = _listing(aas, resource_id, MaxResults=50)
    wide_token = wide.get("NextToken")
    assert len(wide["ScalingPolicies"]) == 10 and wide_token, (
        f"MaxResults=50 returned {len(wide['ScalingPolicies'])} policies with NextToken "
        f"{'present' if wide_token else 'absent'}; a page holds at most ten, plus a token"
    )
    wide_rest = _listing(aas, resource_id, MaxResults=50, NextToken=wide_token)
    wide_listed = [p["PolicyName"] for page in (wide, wide_rest) for p in page["ScalingPolicies"]]
    assert sorted(wide_listed) == sorted(names) and not wide_rest.get("NextToken"), (
        f"MaxResults=50 pages listed {sorted(wide_listed)!r}, expected each of {sorted(names)!r} "
        "once with the second page ending the listing"
    )

    walked = [
        p["PolicyName"]
        for page in aas.get_paginator("describe_scaling_policies").paginate(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id
        )
        for p in page["ScalingPolicies"]
    ]
    assert sorted(walked) == sorted(names), (
        f"the SDK paginator walked {sorted(walked)!r}, "
        f"expected {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
