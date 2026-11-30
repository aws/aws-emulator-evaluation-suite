"""ecsnrt-capacity-provider-service-on-zero-capacity-group-parks-task-provisioning."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-capacity-provider-service-on-zero-capacity-group-parks-task-provisioning"
GROUP = "capacity-provider"
SERVICES = ["ecs", "autoscaling", "ec2"]

#: The ECS-optimized AL2023 AMI, as an SSM alias; the group below never launches it (Max=0).
AMI_ALIAS = "resolve:ssm:/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"

_PARK_DEADLINE_S = 300


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A service whose capacityProviderStrategy names a managed-scaling provider backed by a
    group pinned at Max=0 is accepted: its task parks in PROVISIONING, the service counts it as
    pending not running, and the cluster and group stay at zero capacity throughout."""
    ecs, asg = ctx.client("ecs"), ctx.client("autoscaling")
    net = _network(ctx)
    grp = _capacity_group(ctx, net["subnet"])
    cp = _capacity_provider(ctx, grp["arn"], managed_scaling="ENABLED")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    c = _associate(ctx, cluster, [cp], [])
    assert c["capacityProviders"] == [cp], f"the cluster lists providers {c['capacityProviders']!r}"

    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), requiresCompatibilities=["EC2"],
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main",
                                          "memoryReservation": 64}])
    svc = ctx.unique_name("sim2real-ecsnrt-svc-")
    s = ecs.create_service(cluster=cluster, serviceName=svc, taskDefinition=td["taskDefinitionArn"], desiredCount=1,
                           capacityProviderStrategy=[{"capacityProvider": cp, "weight": 1}])["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, svc))
    assert s.get("capacityProviderStrategy") == [{"capacityProvider": cp, "weight": 1, "base": 0}], (
        f"the strategy read back {s.get('capacityProviderStrategy')!r}"
    )
    assert "launchType" not in s, f"a strategy service also reports launchType {s.get('launchType')!r}"

    arns = _poll(lambda: ecs.list_tasks(cluster=cluster, serviceName=svc)["taskArns"], lambda t: len(t) == 1,
                 timeout_s=_PARK_DEADLINE_S, interval_s=5.0, description=f"{svc} started one task")
    t = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"][0]
    got = (t["lastStatus"], t["desiredStatus"], t.get("capacityProviderName"))
    assert got == ("PROVISIONING", "RUNNING", cp), (
        f"the task is (last, desired, provider) {got!r}, expected ('PROVISIONING', 'RUNNING', {cp!r})"
    )
    s = _poll(lambda: ecs.describe_services(cluster=cluster, services=[svc])["services"][0],
              lambda x: x["pendingCount"] == 1, timeout_s=_PARK_DEADLINE_S, interval_s=5.0,
              description=f"{svc} counts its parked task as pending")
    assert s["runningCount"] == 0, f"the service counts {s['runningCount']} running tasks with no compute"

    cl = ecs.describe_clusters(clusters=[cluster])["clusters"][0]
    assert cl["registeredContainerInstancesCount"] == 0, (
        f"the cluster has {cl['registeredContainerInstancesCount']} container instances, expected 0"
    )
    g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[grp["name"]])["AutoScalingGroups"][0]
    assert (g["DesiredCapacity"], g["Instances"]) == (0, []), (
        f"the Max=0 group moved to desired {g['DesiredCapacity']} with instances {g['Instances']!r}"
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
    ecs.create_cluster(clusterName=name)
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs)["taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait until ECS reports the service INACTIVE (the cluster
    delete registered before it fails while a service is still DRAINING). A task still
    PROVISIONING has no container instance to drain it, so stop it directly rather than wait on
    force-delete alone."""
    ecs = ctx.client("ecs")
    for arn in ecs.list_tasks(cluster=cluster, serviceName=service)["taskArns"]:
        ecs.stop_task(cluster=cluster, task=arn)
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


def _network(ctx, *, public: bool = False) -> dict:
    """A VPC with one subnet (and, if public, an IGW default route), every create paired with its
    delete. The subnet delete waits out task ENIs, which ECS releases asynchronously after a task
    stops."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16")["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    igw = None
    if public:
        igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))
    az = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=az)["Subnet"]["SubnetId"]

    def _drop_subnet() -> None:
        _poll(lambda: ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [sub]}])["NetworkInterfaces"],
              lambda enis: enis == [], timeout_s=600.0, interval_s=10.0, description=f"task ENIs released from {sub}")
        ec2.delete_subnet(SubnetId=sub)

    ctx.on_cleanup(_drop_subnet)
    if public:
        rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"][0]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    return {"vpc": vpc, "subnet": sub}


def _capacity_group(ctx, subnet: str) -> dict:
    """A launch template + an Auto Scaling group pinned at Min=Max=Desired=0, so nothing can
    ever launch (no instance cost, no quota), with both deletes registered."""
    ec2, asg = ctx.client("ec2"), ctx.client("autoscaling")
    lt = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-ecsnrt-lt-"),
        LaunchTemplateData={"ImageId": AMI_ALIAS, "InstanceType": "t3.micro"},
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
                                  VPCZoneIdentifier=subnet)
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
        "managedScaling": {"status": managed_scaling, "targetCapacity": 100}})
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
