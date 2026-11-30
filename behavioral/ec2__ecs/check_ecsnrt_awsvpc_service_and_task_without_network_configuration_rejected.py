"""ecsnrt-awsvpc-service-and-task-without-network-configuration-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-awsvpc-service-and-task-without-network-configuration-rejected"
GROUP = "service-config"
SERVICES = ["ecs", "ec2"]


@tags("axis:rejection", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """For an awsvpc task definition, CreateService and RunTask without networkConfiguration are
    refused with InvalidParameterException and create nothing; with a subnet CreateService succeeds
    and reads back the subnet, empty security groups and assignPublicIp DISABLED.
    """
    ecs = ctx.client("ecs")
    net = _network(ctx)
    cluster = _cluster(ctx, "sim2real-ecsnrt-cl-")
    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), networkMode="awsvpc",
                   requiresCompatibilities=["EC2"],
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_latest",
                                          "memoryReservation": 64}])
    arn = td["taskDefinitionArn"]
    bad = ctx.unique_name("sim2real-ecsnrt-svc-")

    want = ("InvalidParameterException",
            "Network Configuration must be provided when networkMode 'awsvpc' is specified.")
    err = _error(lambda: ecs.create_service(cluster=cluster, serviceName=bad, taskDefinition=arn,
                                            desiredCount=0, launchType="EC2"))
    assert err == want, f"CreateService without networkConfiguration returned {err!r}, expected {want!r}"
    err = _error(lambda: ecs.run_task(cluster=cluster, taskDefinition=arn, launchType="EC2"))
    assert err == want, f"RunTask without networkConfiguration returned {err!r}, expected {want!r}"
    left = ecs.list_services(cluster=cluster)["serviceArns"]
    assert left == [], f"the refused CreateService still left services: {left!r}"

    # Positive control: the same create with a subnet succeeds.
    good = ctx.unique_name("sim2real-ecsnrt-svc-")
    s = ecs.create_service(cluster=cluster, serviceName=good, taskDefinition=arn, desiredCount=0, launchType="EC2",
                           networkConfiguration={"awsvpcConfiguration": {"subnets": [net["subnet"]]}},
                           tags=[{"key": "sim2real", "value": "true"}])["service"]
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, good))
    vpc_cfg = s["networkConfiguration"]["awsvpcConfiguration"]
    assert vpc_cfg["subnets"] == [net["subnet"]], f"subnets read back {vpc_cfg['subnets']!r}"
    assert vpc_cfg.get("securityGroups") == [], f"the omitted security groups read back {vpc_cfg.get('securityGroups')!r}"
    assert vpc_cfg.get("assignPublicIp") == "DISABLED", f"assignPublicIp defaulted to {vpc_cfg.get('assignPublicIp')!r}"
    listed = [a.rsplit("/", 1)[-1] for a in ecs.list_services(cluster=cluster)["serviceArns"]]
    assert listed == [good], f"ListServices returns {listed!r}, expected only the control {good!r}"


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


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; fails loudly if the call succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _cluster(ctx, prefix: str) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "true"}])
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    return name


def _register(ctx, **kwargs) -> dict:
    """Register a task definition and pair it with deregister + delete."""
    ecs = ctx.client("ecs")
    td = ecs.register_task_definition(**kwargs, tags=[{"key": "sim2real", "value": "true"}])[
        "taskDefinition"]
    arn = td["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return td


def _drop_service(ctx, cluster: str, service: str) -> None:
    """Scale to zero, force-delete, and wait for INACTIVE (the cluster delete fails while a
    service is still DRAINING).
    """
    ecs = ctx.client("ecs")
    ecs.delete_service(cluster=cluster, service=service, force=True)
    _poll(lambda: ecs.describe_services(cluster=cluster, services=[service])["services"],
          lambda s: not s or s[0]["status"] == "INACTIVE", timeout_s=300.0, interval_s=5.0,
          description=f"service {service} INACTIVE")


def _network(ctx, *, public: bool = False) -> dict:
    """A VPC with one subnet (and, if public, an IGW default route), each create paired with its
    delete. The subnet delete waits out task ENIs, which ECS releases asynchronously.
    """
    ec2 = ctx.client("ec2")
    tagged = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "true"}]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    igw = None
    if public:
        igw = ec2.create_internet_gateway(TagSpecifications=tagged("internet-gateway"))[
            "InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))
    az = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=az,
                            TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]

    def _drop_subnet() -> None:
        _poll(lambda: ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [sub]}])["NetworkInterfaces"],
              lambda enis: enis == [], timeout_s=600.0, interval_s=10.0, description=f"task ENIs released from {sub}")
        ec2.delete_subnet(SubnetId=sub)

    ctx.on_cleanup(_drop_subnet)
    if public:
        rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"][0]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    return {"vpc": vpc, "subnet": sub}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
