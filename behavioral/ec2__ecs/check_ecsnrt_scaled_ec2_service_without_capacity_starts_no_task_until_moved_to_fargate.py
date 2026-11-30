"""ecsnrt-scaled-ec2-service-without-capacity-starts-no-task-until-moved-to-fargate."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ecsnrt-scaled-ec2-service-without-capacity-starts-no-task-until-moved-to-fargate"
GROUP = "placement"
SERVICES = ["ecs", "ec2"]

_PLACE_DEADLINE_S = 300

_MANAGED_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-ecsnrt"}


def _tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _MANAGED_TAGS.items()]


def _ecs_tags_kv() -> list[dict[str, str]]:
    return [{"key": k, "value": v} for k, v in _MANAGED_TAGS.items()]


@tags("axis:negative-delivery", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Raising an EC2-launch-type service to desiredCount=1 on a cluster with no container
    instances is accepted, yet once the scheduler has demonstrably acted it still runs no task;
    moving the same service to the FARGATE capacity provider, the one missing resource, starts one.
    """
    ecs = ctx.client("ecs")
    net = _network(ctx)
    cluster = ctx.unique_name("sim2real-ecsnrt-cl-")
    # FARGATE associated at create, with NO default strategy -- so the EC2 service stays on EC2.
    made = ecs.create_cluster(clusterName=cluster, capacityProviders=["FARGATE"],
                              tags=_ecs_tags_kv())["cluster"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster))
    assert made.get("defaultCapacityProviderStrategy") == [], (
        f"the cluster gained a default strategy {made.get('defaultCapacityProviderStrategy')!r}"
    )
    awsvpc = {"awsvpcConfiguration": {"subnets": [net["subnet"]]}}
    td = _register(ctx, family=ctx.unique_name("sim2real-ecsnrt-td-"), networkMode="awsvpc",
                   requiresCompatibilities=["EC2", "FARGATE"], cpu="256", memory="512",
                   containerDefinitions=[{"name": "app", "image": "example.invalid/service:dev_build_service_main"}],
                   tags=_ecs_tags_kv())
    arn = td["taskDefinitionArn"]

    broken = ctx.unique_name("sim2real-ecsnrt-ec2svc-")
    ecs.create_service(cluster=cluster, serviceName=broken, taskDefinition=arn, desiredCount=0,
                       launchType="EC2", networkConfiguration=awsvpc,
                       deploymentConfiguration={"minimumHealthyPercent": 0, "maximumPercent": 100},
                       tags=_ecs_tags_kv())
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, broken))
    control = ctx.unique_name("sim2real-ecsnrt-fgsvc-")
    ecs.create_service(cluster=cluster, serviceName=control, taskDefinition=arn, desiredCount=1,
                       launchType="FARGATE", networkConfiguration=awsvpc, tags=_ecs_tags_kv())
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, control))

    up = ecs.update_service(cluster=cluster, service=broken, desiredCount=1)["service"]
    assert up["desiredCount"] == 1, f"UpdateService accepted desiredCount {up['desiredCount']!r}"

    # Barrier: the scheduler has acted on BOTH services -- the control got its task and the EC2
    # service recorded an event about its own placement attempt.
    _poll(lambda: (ecs.list_tasks(cluster=cluster, serviceName=control)["taskArns"],
                   ecs.describe_services(cluster=cluster, services=[broken])["services"][0]["events"]),
          lambda v: len(v[0]) >= 1 and len(v[1]) >= 1, timeout_s=_PLACE_DEADLINE_S, interval_s=5.0,
          description="the control service placed a task and the EC2 service recorded an event")

    s = ecs.describe_services(cluster=cluster, services=[broken])["services"][0]
    state = (s["desiredCount"], s["runningCount"], s["pendingCount"])
    assert state == (1, 0, 0), f"the capacity-less EC2 service is (desired, running, pending) {state!r}, expected (1, 0, 0)"
    tasks = ecs.list_tasks(cluster=cluster, serviceName=broken)["taskArns"]
    assert tasks == [], f"the capacity-less EC2 service has tasks {tasks!r}"

    # Repair the ONE broken thing: give the service compute. Same service, same revision.
    ecs.update_service(cluster=cluster, service=broken, forceNewDeployment=True,
                       capacityProviderStrategy=[{"capacityProvider": "FARGATE", "weight": 1}])
    placed = _poll(lambda: ecs.list_tasks(cluster=cluster, serviceName=broken)["taskArns"],
                   lambda t: len(t) >= 1, timeout_s=_PLACE_DEADLINE_S, interval_s=5.0,
                   description=f"{broken} started a task once moved to FARGATE")
    got = ecs.describe_tasks(cluster=cluster, tasks=placed[:1])["tasks"][0]
    assert got.get("capacityProviderName") == "FARGATE", (
        f"the repaired service's task runs on {got.get('capacityProviderName')!r}, expected 'FARGATE'"
    )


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
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_kv()}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    igw = None
    if public:
        igw = ec2.create_internet_gateway(
            TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _tags_kv()}]
        )["InternetGateway"]["InternetGatewayId"]
        ctx.on_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw))
        ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
        ctx.on_cleanup(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc))
    az = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24", AvailabilityZone=az,
                            TagSpecifications=[{"ResourceType": "subnet", "Tags": _tags_kv()}])["Subnet"]["SubnetId"]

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
