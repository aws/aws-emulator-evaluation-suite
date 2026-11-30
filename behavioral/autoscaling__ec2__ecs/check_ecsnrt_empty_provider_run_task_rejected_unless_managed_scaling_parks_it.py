"""ecsnrt-empty-provider-run-task-rejected-unless-managed-scaling-parks-it."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-empty-provider-run-task-rejected-unless-managed-scaling-parks-it"
GROUP = "capacity-provider"
SERVICES = ["ecs", "autoscaling", "ec2"]

#: The launch template's image: the ECS-optimized AL2023 AMI, as an SSM alias.
AMI_ALIAS = "resolve:ssm:/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"



@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RunTask on an empty Max=0 provider with managed scaling DISABLED, or with launchType EC2, is
    refused with InvalidParameterException and leaves no task; the same RunTask on a sibling
    provider with managed scaling ENABLED is accepted and parks one task in PROVISIONING."""
    ecs = ctx.client("ecs")
    net = _network(ctx)
    off = _capacity_provider(ctx, _capacity_group(ctx, net["subnet"])["arn"], managed_scaling="DISABLED")
    on = _capacity_provider(ctx, _capacity_group(ctx, net["subnet"])["arn"], managed_scaling="ENABLED")
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    _associate(ctx, cluster, [off, on], [])
    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), requiresCompatibilities=["EC2"],
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main",
                                          "memoryReservation": 64}])["taskDefinitionArn"]

    code, code_msg = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=td,
                                            capacityProviderStrategy=[{"capacityProvider": off, "weight": 1}]))
    assert code == "InvalidParameterException", f"RunTask on the unmanaged empty provider returned {code!r}"
    want = f"The specified capacity provider '{off}' contains no container instances."
    assert code_msg == want, f"RunTask on the unmanaged empty provider said {code_msg!r}, expected {want!r}"
    code, code_msg = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=td, launchType="EC2"))
    assert code == "InvalidParameterException", f"RunTask EC2 on the instance-less cluster returned {code!r}"
    want = "No Container Instances were found in your cluster."
    assert code_msg == want, f"RunTask EC2 on the instance-less cluster said {code_msg!r}, expected {want!r}"
    assert ecs.list_tasks(cluster=cluster)["taskArns"] == [], "a refused RunTask left a task"

    # Positive control: the managed-scaling provider accepts and parks the task.
    r = ecs.run_task(cluster=cluster, taskDefinition=td, capacityProviderStrategy=[{"capacityProvider": on, "weight": 1}])
    for t in r["tasks"]:
        ctx.on_cleanup(lambda a=t["taskArn"]: ecs.stop_task(cluster=cluster, task=a))
    assert r["failures"] == [], f"the managed provider's RunTask reported failures {r['failures']!r}"
    got = [(t["lastStatus"], t.get("capacityProviderName")) for t in r["tasks"]]
    assert got == [("PROVISIONING", on)], f"the managed provider's RunTask returned {got!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last
    one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS error code fn() raises; a SUCCESS is itself the finding, so it fails loudly."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response.get("Error", {}).get("Message", "")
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
    delete registered before it fails while a service is still DRAINING)."""
    ecs = ctx.client("ecs")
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
