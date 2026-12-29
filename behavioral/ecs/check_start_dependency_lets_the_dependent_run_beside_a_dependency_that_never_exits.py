"""start-dependency-lets-the-dependent-run-beside-a-dependency-that-never-exits."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-dependency-lets-the-dependent-run-beside-a-dependency-that-never-exits"
GROUP = "container-dependencies"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
# The dependency outlives the whole check; only a START dependency lets the dependent run beside it.
_SIDECAR_SLEEP_S = 600
_SAW_MARKER_EXIT = 5
_NO_MARKER_EXIT = 3
# A shell that ignores SIGTERM is killed (128 + SIGKILL) once its stopTimeout passes.
_KILLED_EXIT = 137


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float, interval_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _network(ctx, ec2, label: str):
    """A tagged VPC with one public subnet and a security group with no ingress."""

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda g=igw: ec2.delete_internet_gateway(InternetGatewayId=g),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda g=igw, v=vpc: ec2.detach_internet_gateway(InternetGatewayId=g, VpcId=v),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"]
    assert len(tables) == 1, f"expected the new VPC's one main route table, got {len(tables)}"
    ec2.create_route(RouteTableId=tables[0]["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _delete_subnet(ec2, s))
    group = ec2.create_security_group(GroupName=label, Description="sim2real task egress only",
                                      VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda g=group, v=vpc: _delete_group(ec2, g, v))
    return subnet, group


def _interfaces_released(ec2, vpc: str) -> None:
    """Wait until the task interfaces placed in the VPC are released."""
    _poll(lambda: ec2.describe_network_interfaces(
              Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"],
          lambda enis: not enis, "release of the task interfaces in the VPC", 240.0)


def _delete_group(ec2, group: str, vpc: str) -> None:
    _interfaces_released(ec2, vpc)
    try:
        ec2.delete_security_group(GroupId=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _delete_subnet(ec2, subnet: str) -> None:
    try:
        ec2.delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _stop_and_wait(ecs, cluster: str, task: str) -> None:
    ecs.stop_task(cluster=cluster, task=task, reason="sim2real cleanup")
    _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"],
          lambda ts: not ts or ts[0]["lastStatus"] == "STOPPED", "task STOPPED", 300.0)


def _container(task: dict, name: str) -> dict:
    found = [c for c in task["containers"] if c["name"] == name]
    assert len(found) == 1, f"expected one container named {name!r}, got {task['containers']!r}"
    return found[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A START dependency lets the dependent container run while the container it waits on is
    still running: the dependent reads the marker the sidecar wrote to a shared volume.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDependency.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ecs-stdp-")
    tag = [{"key": "sim2real", "value": label}]

    subnet, group = _network(ctx, ec2, label)

    cluster = ecs.create_cluster(clusterName=label, tags=tag)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    mount = [{"sourceVolume": "shared", "containerPath": "/shared"}]
    wait_for_marker = (
        "for i in $(seq 1 60); do "
        f"if [ -f /shared/up ]; then exit {_SAW_MARKER_EXIT}; fi; sleep 1; "
        f"done; exit {_NO_MARKER_EXIT}"
    )
    td_arn = ecs.register_task_definition(
        family=label,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        tags=tag,
        volumes=[{"name": "shared"}],
        containerDefinitions=[
            {
                "name": "sidecar",
                "image": _IMAGE,
                "essential": False,
                "stopTimeout": 2,
                "mountPoints": mount,
                "command": ["sh", "-c", f"touch /shared/up && sleep {_SIDECAR_SLEEP_S}"],
            },
            {
                "name": "main",
                "image": _IMAGE,
                "essential": True,
                "mountPoints": mount,
                "command": ["sh", "-c", wait_for_marker],
                "dependsOn": [{"containerName": "sidecar", "condition": "START"}],
            },
        ],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]),
                             "ClientException"))
    ctx.on_cleanup(_teardown(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a),
                             "ClientException"))

    resp = ecs.run_task(
        cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "ENABLED"}},
        startedBy=label[:36],
    )
    for placed in resp["tasks"]:
        ctx.on_cleanup(lambda t=placed["taskArn"]: _stop_and_wait(ecs, cluster, t))
    assert len(resp["tasks"]) == 1 and not resp["failures"], (
        f"RunTask placed {len(resp['tasks'])} task(s), failures {resp['failures']!r}"
    )
    task_arn = resp["tasks"][0]["taskArn"]

    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 15.0))
    task = _poll(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"],
        lambda ts: len(ts) == 1 and ts[0]["lastStatus"] == "STOPPED",
        "task STOPPED", budget,
    )[0]

    main = _container(task, "main")
    assert main.get("exitCode") == _SAW_MARKER_EXIT, (
        f"the dependent should start beside the running sidecar and see its marker "
        f"(exit {_SAW_MARKER_EXIT}), got {main!r}"
    )
    assert task.get("stopCode") == "EssentialContainerExited", (
        f"the task should stop when its essential container exits, got {task.get('stopCode')!r}"
    )
    sidecar = _container(task, "sidecar")
    assert sidecar.get("lastStatus") == "STOPPED", (
        f"the sidecar should be stopped with its task, got {sidecar.get('lastStatus')!r}"
    )
    assert sidecar.get("exitCode") == _KILLED_EXIT, (
        f"the still-sleeping sidecar should be killed when its task stops "
        f"(exit {_KILLED_EXIT}), got {sidecar!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
