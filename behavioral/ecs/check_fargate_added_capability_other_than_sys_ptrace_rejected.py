"""fargate-added-capability-other-than-sys-ptrace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-added-capability-other-than-sys-ptrace-rejected"
GROUP = "linux-capabilities"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
# CAP_SYS_PTRACE is capability number 19 in linux/capability.h.
_PTRACE_BIT = 1 << 19
# A container exits HELD when its effective capability set carries CAP_SYS_PTRACE, else LACKED.
_GRANTED_HELD, _GRANTED_LACKED = 81, 82
_PLAIN_HELD, _PLAIN_LACKED = 91, 92
_NET_CIDR = "10.75.0.0/16"
_SUBNET_CIDR = "10.75.4.0/24"


def _cap_probe(held: int, lacked: int) -> list[str]:
    script = (
        "eff=; while read -r key val; do [ \"$key\" = CapEff: ] && eff=$val; done < /proc/self/status; "
        f"if [ $(( 0x$eff & {_PTRACE_BIT} )) -ne 0 ]; then exit {held}; fi; exit {lacked}"
    )
    return ["/bin/bash", "-c", script]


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
    label = ctx.unique_name("sim2real-ecs-cap-")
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


def _family_revisions(ecs, family: str) -> list[str]:
    arns: list[str] = []
    for status in ("ACTIVE", "INACTIVE"):
        for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status
        ):
            arns.extend(page["taskDefinitionArns"])
    return arns


def _definition(family: str, added: list[str]) -> dict:
    return {
        "family": family, "networkMode": "awsvpc", "requiresCompatibilities": ["FARGATE"],
        "cpu": "256", "memory": "512",
        "containerDefinitions": [
            {"name": "plain", "image": _IMAGE, "essential": False,
             "command": _cap_probe(_PLAIN_HELD, _PLAIN_LACKED)},
            {"name": "granted", "image": _IMAGE, "essential": True,
             "linuxParameters": {"capabilities": {"add": added}},
             "dependsOn": [{"containerName": "plain", "condition": "COMPLETE"}],
             "command": _cap_probe(_GRANTED_HELD, _GRANTED_LACKED)},
        ],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Fargate accepts SYS_PTRACE as the one added Linux capability, and the granted container holds
    it while its sibling does not; adding NET_ADMIN instead is refused and registers no revision.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    subnet_id, group_id = _build_network(ctx, ec2)

    cluster = ctx.unique_name("sim2real-ecs-cap-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_swallow(lambda: _drop_cluster(ecs, cluster), "ClusterNotFoundException"))

    # Positive control: the documented exception registers and takes effect inside the container.
    ok_family = ctx.unique_name("sim2real-ecs-cap-ptrace-")
    ok_arn = ecs.register_task_definition(**_definition(ok_family, ["SYS_PTRACE"]))[
        "taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, ok_arn))
    launched = ecs.run_task(
        cluster=cluster, taskDefinition=ok_arn, launchType="FARGATE", count=1,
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
        what="task ran both capability probes to completion",
    )
    by_name = {c["name"]: c for c in done["containers"]}
    granted_exit = by_name["granted"].get("exitCode")
    assert granted_exit == _GRANTED_HELD, (
        f"container with SYS_PTRACE added exited {granted_exit!r}: {_GRANTED_HELD} means CapEff "
        f"holds CAP_SYS_PTRACE, {_GRANTED_LACKED} means it does not; "
        f"reason {by_name['granted'].get('reason')!r}"
    )
    plain_exit = by_name["plain"].get("exitCode")
    assert plain_exit == _PLAIN_LACKED, (
        f"container with no added capability exited {plain_exit!r}: {_PLAIN_LACKED} means CapEff "
        f"lacks CAP_SYS_PTRACE, {_PLAIN_HELD} means the default set already carries it"
    )

    # The one break: any other added capability.
    bad_family = ctx.unique_name("sim2real-ecs-cap-netadmin-")
    refused_cap = "NET_ADMIN"
    try:
        accepted = ecs.register_task_definition(**_definition(bad_family, [refused_cap]))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        bad_arn = accepted["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(lambda: _drop_task_definition(ecs, bad_arn))
        raise AssertionError(f"a Fargate revision adding {refused_cap} was registered, not refused")
    expected = ("ClientException", f"{refused_cap} is not allowed on Fargate.")
    assert got == expected, f"registering {refused_cap} was refused with {got!r}, expected {expected!r}"
    stray = _family_revisions(ecs, bad_family)
    assert stray == [], f"the refused registration still left {len(stray)} revision(s) of its family"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
