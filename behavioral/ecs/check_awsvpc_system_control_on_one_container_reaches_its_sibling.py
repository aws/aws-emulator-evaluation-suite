"""awsvpc-system-control-on-one-container-reaches-its-sibling."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-system-control-on-one-container-reaches-its-sibling"
GROUP = "container-kernel-parameters"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_SYSCTL = "net.ipv4.tcp_keepalive_time"
# Not the kernel default (7200), so only an applied setting can produce it.
_WANT = "4321"
_PROC = "/proc/sys/net/ipv4/tcp_keepalive_time"
# Each container exits with its own "seen" code when it reads the configured value, and with
# its own "missed" code otherwise, so the two verdicts cannot be confused.
_SETTER_SEEN, _SETTER_MISSED = 61, 62
_SIBLING_SEEN, _SIBLING_MISSED = 71, 72
_NET_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.4.0/24"


def _probe(seen: int, missed: int) -> list[str]:
    script = f'v=$(cat {_PROC}); if [ "$v" = "{_WANT}" ]; then exit {seen}; fi; exit {missed}'
    return ["/bin/sh", "-c", script]


def _swallow(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the codes saying the resource is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _until(read, ok, *, budget_s: float, pause_s: float, what: str):
    """Read until ``ok`` holds; raise naming ``what`` and the last read when the budget ends."""
    stop_at = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _on_busy(act, busy: tuple[str, ...], *, tries: int = 10) -> None:
    """Run ``act``, backing off while AWS reports the resource as still in use."""
    pause = 2.0
    for attempt in range(tries):
        try:
            act()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _labels(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _build_network(ctx, ec2) -> tuple[str, str]:
    """One public subnet in a VPC of the check's own, and a security group that admits nothing."""
    label = ctx.unique_name("sim2real-ecs-sysctl-")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"region {ctx.region} reports no available availability zone"
    vpc_id = ec2.create_vpc(
        CidrBlock=_NET_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(label)}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow(lambda: _on_busy(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             ("DependencyViolation",)), "InvalidVpcID.NotFound"))
    gw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _labels(label)}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw_id),
                            "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc_id)
    ctx.on_cleanup(_swallow(
        lambda: _on_busy(lambda: ec2.detach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc_id),
                         ("DependencyViolation",)),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                 {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"]
    assert len(tables) == 1, f"new VPC has {len(tables)} main route tables, expected 1"
    ec2.create_route(RouteTableId=tables[0]["RouteTableId"],
                     DestinationCidrBlock="0.0.0.0/0", GatewayId=gw_id)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(label)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: _on_busy(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             ("DependencyViolation",)), "InvalidSubnetID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=label, Description="sim2real task group with no inbound rule", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _labels(label)}],
    )["GroupId"]
    ctx.on_cleanup(_swallow(lambda: _on_busy(lambda: ec2.delete_security_group(GroupId=group_id),
                                             ("DependencyViolation",)), "InvalidGroup.NotFound"))
    return subnet_id, group_id


def _drop_cluster(ecs, cluster: str) -> None:
    _on_busy(lambda: ecs.delete_cluster(cluster=cluster),
             ("ClusterContainsTasksException", "UpdateInProgressException"))


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    failed = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    assert not failed, f"DeleteTaskDefinitions refused the check's revision: {failed!r}"


def _halt_task(ec2, ecs, cluster: str, task_arn: str, subnet_id: str) -> None:
    """Stop the task and wait until its network interface has left the subnet."""
    try:
        ecs.stop_task(cluster=cluster, task=task_arn, reason="check cleanup")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
            raise
    _until(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: not enis, budget_s=300.0, pause_s=2.0,
        what="task network interface released",
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """In an awsvpc Fargate task a namespaced sysctl set on one container applies to every
    container: a sibling without systemControls reads the same kernel value as the setter.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_SystemControl.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    subnet_id, group_id = _build_network(ctx, ec2)

    cluster = ctx.unique_name("sim2real-ecs-sysctl-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_swallow(lambda: _drop_cluster(ecs, cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-ecs-sysctl-td-")
    registered = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        containerDefinitions=[
            {"name": "setter", "image": _IMAGE, "essential": False,
             "systemControls": [{"namespace": _SYSCTL, "value": _WANT}],
             "command": _probe(_SETTER_SEEN, _SETTER_MISSED)},
            {"name": "sibling", "image": _IMAGE, "essential": True,
             "dependsOn": [{"containerName": "setter", "condition": "COMPLETE"}],
             "command": _probe(_SIBLING_SEEN, _SIBLING_MISSED)},
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]
    td_arn = registered["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, td_arn))

    stored = {c["name"]: c for c in ecs.describe_task_definition(
        taskDefinition=td_arn)["taskDefinition"]["containerDefinitions"]}
    assert stored["setter"].get("systemControls") == [{"namespace": _SYSCTL, "value": _WANT}], (
        f"setter systemControls read back as {stored['setter'].get('systemControls')!r}"
    )
    assert not stored["sibling"].get("systemControls"), (
        f"sibling was registered without systemControls but reads back "
        f"{stored['sibling'].get('systemControls')!r}"
    )

    launched = ecs.run_task(
        cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id], "securityGroups": [group_id], "assignPublicIp": "ENABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    assert not launched.get("failures"), f"RunTask reported failures: {launched['failures']!r}"
    task_arn = launched["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _halt_task(ec2, ecs, cluster, task_arn, subnet_id))

    done = _until(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0],
        lambda t: t.get("lastStatus") == "STOPPED", budget_s=600.0, pause_s=2.0,
        what="task ran both containers to completion",
    )
    by_name = {c["name"]: c for c in done["containers"]}
    assert done.get("stopCode") == "EssentialContainerExited", (
        f"task stopped with stopCode {done.get('stopCode')!r}, reason {done.get('stoppedReason')!r}"
    )
    setter_exit = by_name["setter"].get("exitCode")
    assert setter_exit == _SETTER_SEEN, (
        f"setter exited {setter_exit!r}: {_SETTER_SEEN} means it read {_SYSCTL}={_WANT}, "
        f"{_SETTER_MISSED} means it read another value; reason {by_name['setter'].get('reason')!r}"
    )
    sibling_exit = by_name["sibling"].get("exitCode")
    assert sibling_exit == _SIBLING_SEEN, (
        f"sibling exited {sibling_exit!r}: {_SIBLING_SEEN} means the setter's {_SYSCTL}={_WANT} "
        f"reached it, {_SIBLING_MISSED} means it did not; reason {by_name['sibling'].get('reason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
