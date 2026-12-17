"""fargate-run-task-of-an-ipc-mode-task-definition-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-run-task-of-an-ipc-mode-task-definition-rejected"
GROUP = "launch-type-compatibility"
SERVICES = ["ecs"]

# Amazon Linux 2023 image index published by AWS, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
# The control's container exits with this code, so a run that never executed it cannot match.
_CONTROL_EXIT = 47
_NET_CIDR = "10.74.0.0/16"
_SUBNET_CIDR = "10.74.4.0/24"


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
    label = ctx.unique_name("sim2real-ecs-ipc-")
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


def _register(ecs, family: str, **extra) -> dict:
    return ecs.register_task_definition(
        family=family, networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "main", "image": _IMAGE, "essential": True,
                               "command": ["/bin/sh", "-c", f"exit {_CONTROL_EXIT}"]}],
        tags=[{"key": "sim2real", "value": CHECK}], **extra,
    )["taskDefinition"]


def _family_tasks(ecs, cluster: str, family: str) -> list[str]:
    arns: list[str] = []
    for status in ("RUNNING", "STOPPED"):
        for page in ecs.get_paginator("list_tasks").paginate(
            cluster=cluster, family=family, desiredStatus=status
        ):
            arns.extend(page["taskArns"])
    return arns


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A task definition with ipcMode registers without FARGATE among its compatibilities, so RunTask
    on Fargate refuses it and starts nothing, while the same definition without ipcMode runs there.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-tasks-services.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    subnet_id, group_id = _build_network(ctx, ec2)
    network = {"awsvpcConfiguration": {
        "subnets": [subnet_id], "securityGroups": [group_id], "assignPublicIp": "ENABLED"}}

    cluster = ctx.unique_name("sim2real-ecs-ipc-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_swallow(lambda: _drop_cluster(ecs, cluster), "ClusterNotFoundException"))

    # Positive control: the legal neighbour, identical but for ipcMode, runs on Fargate.
    plain_family = ctx.unique_name("sim2real-ecs-ipc-plain-")
    plain = _register(ecs, plain_family)
    plain_arn = plain["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, plain_arn))
    assert "FARGATE" in plain.get("compatibilities", []), (
        f"without ipcMode the revision lists compatibilities {plain.get('compatibilities')!r}"
    )
    launched = ecs.run_task(cluster=cluster, taskDefinition=plain_arn, launchType="FARGATE",
                            count=1, networkConfiguration=network,
                            tags=[{"key": "sim2real", "value": CHECK}])
    assert not launched.get("failures"), f"RunTask of the control failed: {launched['failures']!r}"
    plain_task = launched["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _halt_task(ec2, ecs, cluster, plain_task, subnet_id))
    done = _until(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[plain_task])["tasks"][0],
        lambda t: t.get("lastStatus") == "STOPPED", budget_s=600.0, pause_s=2.0,
        what="control task ran its container to completion",
    )
    control_exit = done["containers"][0].get("exitCode")
    assert control_exit == _CONTROL_EXIT, (
        f"control container exited {control_exit!r}, expected {_CONTROL_EXIT}; "
        f"stoppedReason {done.get('stoppedReason')!r}"
    )

    # The one break: ipcMode, a parameter Fargate does not support.
    ipc_family = ctx.unique_name("sim2real-ecs-ipc-shared-")
    shared = _register(ecs, ipc_family, ipcMode="task")
    shared_arn = shared["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, shared_arn))
    assert shared.get("ipcMode") == "task", f"ipcMode read back as {shared.get('ipcMode')!r}"
    assert "FARGATE" not in shared.get("compatibilities", []), (
        f"a revision with ipcMode lists compatibilities {shared.get('compatibilities')!r}"
    )

    try:
        accepted = ecs.run_task(
            cluster=cluster, taskDefinition=shared_arn, launchType="FARGATE", count=1,
            networkConfiguration=network, tags=[{"key": "sim2real", "value": CHECK}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        for started in accepted.get("tasks", []):
            ctx.on_cleanup(lambda arn=started["taskArn"]: _halt_task(ec2, ecs, cluster, arn, subnet_id))
        raise AssertionError(f"RunTask of the ipcMode revision on Fargate was accepted: {accepted!r}")
    expected = ("InvalidParameterException", "Task definition does not support launch_type FARGATE.")
    assert got == expected, f"RunTask of the ipcMode revision was refused with {got!r}, expected {expected!r}"

    leaked = _family_tasks(ecs, cluster, ipc_family)
    assert leaked == [], f"the refused RunTask still left {len(leaked)} task(s) of its family"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
