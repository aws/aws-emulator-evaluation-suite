"""ecsnrt-cluster-default-strategy-decides-service-launch-type."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-cluster-default-strategy-decides-service-launch-type"
GROUP = "capacity-provider"
SERVICES = ["ecs", "autoscaling", "ec2"]

#: The launch template's image: the ECS-optimized AL2023 AMI, as an SSM alias.
AMI_ALIAS = "resolve:ssm:/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"

#: Every resource this check creates carries this tag, so a tag search finds any remainder.
_MANAGED_TAGS = {"sim2real": "ecsnrt"}


def _tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _MANAGED_TAGS.items()]


def _ecs_tags_kv() -> list[dict[str, str]]:
    return [{"key": k, "value": v} for k, v in _MANAGED_TAGS.items()]



@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service created with neither launchType nor strategy, on a cluster whose provider carries
    an EMPTY default strategy, resolves to launchType EC2 with no strategy. Once the cluster's
    default strategy names that provider, only the NEXT such service inherits it; this one is not rewritten.
    """
    ecs = ctx.client("ecs")
    subnet = ctx.network().subnet_ids[0]
    cp = _capacity_provider(ctx, _capacity_group(ctx, subnet)["arn"], managed_scaling="DISABLED")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    c = _associate(ctx, cluster, [cp], [])
    assert c["defaultCapacityProviderStrategy"] == [], f"the default strategy is {c['defaultCapacityProviderStrategy']!r}"
    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), requiresCompatibilities=["EC2"],
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main",
                                          "memoryReservation": 64}])["taskDefinitionArn"]

    first = ctx.unique_name("sim2real-ecsnrt-svc-")
    s1 = ecs.create_service(cluster=cluster, serviceName=first, taskDefinition=td, desiredCount=0,
                            tags=_ecs_tags_kv())["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, first))
    assert (s1.get("launchType"), s1.get("capacityProviderStrategy")) == ("EC2", None), (
        f"with no cluster default, the service resolved to {(s1.get('launchType'), s1.get('capacityProviderStrategy'))!r}"
    )

    _retry_codes(lambda: ecs.put_cluster_capacity_providers(
        cluster=cluster, capacityProviders=[cp],
        defaultCapacityProviderStrategy=[{"capacityProvider": cp, "weight": 1}]),
        ("UpdateInProgressException",), f"set the default on {cluster}")
    c = _poll(lambda: ecs.describe_clusters(clusters=[cluster])["clusters"][0],
              lambda x: x["defaultCapacityProviderStrategy"] != [], timeout_s=120.0, interval_s=5.0,
              description=f"{cluster} reports its default strategy")
    assert c["defaultCapacityProviderStrategy"] == [{"capacityProvider": cp, "weight": 1, "base": 0}], (
        f"the default strategy read back {c['defaultCapacityProviderStrategy']!r}"
    )

    second = ctx.unique_name("sim2real-ecsnrt-svc-")
    ecs.create_service(cluster=cluster, serviceName=second, taskDefinition=td, desiredCount=0,
                       tags=_ecs_tags_kv())
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, second))
    s2 = ecs.describe_services(cluster=cluster, services=[second])["services"][0]
    assert s2.get("capacityProviderStrategy") == [{"capacityProvider": cp, "weight": 1, "base": 0}], (
        f"the service created under a default inherited {s2.get('capacityProviderStrategy')!r}"
    )
    assert "launchType" not in s2, f"the inheriting service also reports launchType {s2.get('launchType')!r}"
    again = ecs.describe_services(cluster=cluster, services=[first])["services"][0]
    assert (again.get("launchType"), again.get("capacityProviderStrategy")) == ("EC2", None), (
        f"setting the default rewrote the earlier service to {(again.get('launchType'), again.get('capacityProviderStrategy'))!r}"
    )


# ===== helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; a SUCCESS is itself the finding, so it fails loudly."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _cluster(ctx, prefix: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)

    def _drop_cluster() -> None:
        """Stop whatever a capacity provider still holds PROVISIONING, then delete -- retrying the
        refusals ECS returns while a provider detachment or a task stop is still settling."""
        for arn in ecs.list_tasks(cluster=name, desiredStatus="RUNNING")["taskArns"]:
            ecs.stop_task(cluster=name, task=arn)
        _retry_codes(lambda: ecs.delete_cluster(cluster=name),
                     ("ClusterContainsTasksException", "ClusterContainsServicesException",
                      "UpdateInProgressException", "ResourceInUseException"), f"delete cluster {name}", 600.0)

    ctx.on_cleanup(_drop_cluster)
    ecs.create_cluster(clusterName=name, tags=_ecs_tags_kv())
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=_ecs_tags_kv())["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait until ECS reports the service INACTIVE (the cluster
    delete registered before it fails while a service is still DRAINING)."""
    ecs = ctx.client("ecs")
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


def _capacity_group(ctx, subnet: str) -> dict:
    """A launch template + an Auto Scaling group pinned at Min=Max=Desired=0, so nothing can
    ever launch (no instance cost, no quota), with both deletes registered."""
    ec2, asg = ctx.client("ec2"), ctx.client("autoscaling")
    lt = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-ecsnrt-lt-"),
        LaunchTemplateData={"ImageId": AMI_ALIAS, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _tags_kv()}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: ec2.delete_launch_template(LaunchTemplateId=lt))
    name = ctx.unique_name("sim2real-ecsnrt-asg-")

    def _drop_group() -> None:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
              lambda g: g == [], timeout_s=600.0, interval_s=10.0, description=f"group {name} deleted")

    ctx.on_cleanup(_drop_group)
    asg.create_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
                                  LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"},
                                  VPCZoneIdentifier=subnet,
                                  Tags=[{"ResourceType": "auto-scaling-group", "ResourceId": name,
                                        "Key": k, "Value": v, "PropagateAtLaunch": False}
                                       for k, v in _MANAGED_TAGS.items()])
    g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    return {"name": name, "arn": g["AutoScalingGroupARN"], "lt": lt}


def _capacity_provider(ctx, group_arn: str, *, managed_scaling: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecsnrt-cp-")

    def _drop_cp() -> None:
        _retry_codes(lambda: ecs.delete_capacity_provider(capacityProvider=name),
                     ("ResourceInUseException", "UpdateInProgressException"), f"delete {name}")
        _poll(lambda: ecs.describe_capacity_providers(capacityProviders=[name])["capacityProviders"],
              lambda c: not c or c[0]["status"] == "INACTIVE", timeout_s=600.0, interval_s=10.0,
              description=f"capacity provider {name} INACTIVE")

    ctx.on_cleanup(_drop_cp)
    ecs.create_capacity_provider(name=name, autoScalingGroupProvider={
        "autoScalingGroupArn": group_arn, "managedTerminationProtection": "DISABLED",
        "managedScaling": {"status": managed_scaling, "targetCapacity": 100}}, tags=_ecs_tags_kv())
    return name


def _associate(ctx, cluster: str, providers: list, default: list) -> dict:
    """PutClusterCapacityProviders, then poll the cluster's attachments to UPDATE_COMPLETE; the
    disassociation is registered first and retries while ECS still holds the providers busy."""
    ecs = ctx.client("ecs")

    def _detach() -> None:
        # A task still PROVISIONING on a provider keeps it in use; stop it before detaching.
        for arn in ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]:
            ecs.stop_task(cluster=cluster, task=arn)
        _retry_codes(lambda: ecs.put_cluster_capacity_providers(cluster=cluster, capacityProviders=[],
                                                                defaultCapacityProviderStrategy=[]),
                     ("ResourceInUseException", "UpdateInProgressException"), f"disassociate {cluster}", 600.0)

    ctx.on_cleanup(_detach)
    _retry_codes(lambda: ecs.put_cluster_capacity_providers(cluster=cluster, capacityProviders=providers,
                                                            defaultCapacityProviderStrategy=default),
                 ("ClusterNotFoundException", "UpdateInProgressException"), f"associate {cluster}")
    return _poll(lambda: ecs.describe_clusters(clusters=[cluster], include=["ATTACHMENTS"])["clusters"][0],
                 lambda c: c.get("attachmentsStatus") == "UPDATE_COMPLETE", timeout_s=300.0, interval_s=5.0,
                 description=f"cluster {cluster} attachments UPDATE_COMPLETE")


def _retry_codes(fn, codes, what: str, timeout_s: float = 300.0):
    """Retry fn() while it raises one of `codes` (a documented transient refusal), bounded."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
