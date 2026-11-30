"""awsvpc-task-private-ip-lies-inside-its-own-subnet-cidr."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-task-private-ip-lies-inside-its-own-subnet-cidr"
GROUP = "task-networking"
SERVICES = ["ec2", "ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023-minimal"
_VPC_CIDR = "10.117.0.0/16"
_SUBNET_CIDR = "10.117.42.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float = 5.0):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"condition not met within {timeout_s}s; last value: {last!r}")
        time.sleep(interval_s)


def _eni_ip(task) -> str | None:
    for att in task.get("attachments", []):
        if att.get("type") == "ElasticNetworkInterface":
            return {d["name"]: d.get("value") for d in att.get("details", [])}.get("privateIPv4Address")
    return None


def _stop_and_wait(ecs, cluster: str, task_arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=task_arn, reason="cleanup")
    _poll_until(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"],
                lambda rows: not rows or rows[0]["lastStatus"] == "STOPPED", timeout_s=300.0)


def _wait_enis_gone(ec2, subnet_id: str) -> None:
    """A stopped Fargate task's ENI is released asynchronously; deleting the SG or subnet before
    it is gone fails with DependencyViolation."""
    _poll_until(lambda: ec2.describe_network_interfaces(
                    Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
                lambda enis: enis == [], timeout_s=300.0, interval_s=10.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Fargate task launched into a subnet of a non-default VPC gets an ENI whose private IPv4
    address lies inside THAT subnet's CIDR, on DescribeTasks and the container record.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-networking.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-behav-ecs-cidr-")

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(VpcId=vpc_id, InternetGatewayId=igw)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(VpcId=vpc_id, InternetGatewayId=igw),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    rt = ec2.create_route_table(VpcId=vpc_id)["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rt), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    az = ec2.describe_availability_zones()["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=az)["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: (_wait_enis_gone(ec2, subnet_id), ec2.delete_subnet(SubnetId=subnet_id)),
                             "InvalidSubnetID.NotFound"))
    assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(GroupName=name, Description="task", VpcId=vpc_id)["GroupId"]
    ctx.on_cleanup(_teardown(lambda: (_wait_enis_gone(ec2, subnet_id), ec2.delete_security_group(GroupId=sg)),
                             "InvalidGroup.NotFound"))

    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    td_arn = ecs.register_task_definition(
        family=name, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "app", "image": _IMAGE, "essential": True, "command": ["sleep", "300"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: (ecs.deregister_task_definition(taskDefinition=td_arn),
                            ecs.delete_task_definitions(taskDefinitions=[td_arn])))

    resp = ecs.run_task(
        cluster=name, taskDefinition=td_arn, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
    )
    assert not resp.get("failures"), f"RunTask failures: {resp.get('failures')!r}"
    task_arn = resp["tasks"][0]["taskArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_and_wait(ecs, name, task_arn), "InvalidParameterException"))

    cidr = ipaddress.ip_network(_SUBNET_CIDR)
    task = _poll_until(lambda: ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0],
                       lambda t: t["lastStatus"] == "RUNNING" and _eni_ip(t) is not None,
                       timeout_s=300.0)
    described_ip = _eni_ip(task)
    assert described_ip and ipaddress.ip_address(described_ip) in cidr, (
        f"DescribeTasks reports ENI privateIPv4Address {described_ip!r}, outside subnet {subnet_id} ({_SUBNET_CIDR})"
    )
    container_ips = [n.get("privateIpv4Address") for n in task["containers"][0].get("networkInterfaces", [])]
    assert container_ips == [described_ip], (
        f"the container's networkInterfaces carry {container_ips!r}, expected [{described_ip!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
