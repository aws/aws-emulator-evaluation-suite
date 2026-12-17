"""run-task-places-the-copies-memory-holds-and-refuses-the-rest-on-one-instance."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-places-the-copies-memory-holds-and-refuses-the-rest-on-one-instance"
GROUP = "partial-batch"
SERVICES = ["ecs"]
_RUN_BUDGET_S = 1200
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "2a72550bb0fa21f562db34ad3ed2813f388a20a82cb38fafa9f040078f1cda76")
_AGENT_ACTIONS = [
    "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint", "ecs:Poll",
    "ecs:RegisterContainerInstance", "ecs:StartTelemetrySession", "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange", "ecs:SubmitTaskStateChange", "ecs:UpdateContainerInstancesState",
    "ecs:TagResource",
]
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _undo(fn, *gone: str):
    """A cleanup calling ``fn`` that returns only on the resource's own ``gone`` codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _within(ctx, ceiling: float) -> float:
    """``ceiling`` seconds, trimmed to what is left of the check's own time."""
    ceiling = min(ceiling, _RUN_BUDGET_S)
    left = ctx.time_left()
    return ceiling if left is None else max(1.0, min(ceiling, left - 90))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; the pause grows from 2 s so a ready target answers at once."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _network(ctx, ec2) -> str:
    """A public subnet in a VPC of the check's own, in a zone that offers t3.micro; its id."""
    spec = [{"ResourceType": "vpc", "Tags": _TAG}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _TAG}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                         "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_undo(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                         "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": _TAG}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_undo(lambda: ec2.disassociate_route_table(AssociationId=assoc), "InvalidAssociationID.NotFound"))
    return subnet


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role carries only what the container agent calls; its name."""
    name = ctx.unique_name("sim2real-ecsagent-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    agent = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                         "NoSuchEntity"))
    return name


def _cluster(ctx, ecs, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_undo(lambda: _drop_cluster(ecs, name), "ClusterNotFoundException"))
    return name


def _drop_cluster(ecs, name: str) -> None:
    """Delete the cluster once its deregistered instances and stopped tasks have let go of it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] in (
                "ClusterContainsContainerInstancesException", "ClusterContainsTasksException")
            if not busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _family(ctx, ecs, memory: int) -> str:
    """A one-container task definition that sleeps with ``memory`` MiB reserved; its ARN."""
    family = ctx.unique_name("sim2real-sleeper-")
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "sleeper", "image": _IMAGE, "essential": True,
                               "memory": memory, "cpu": 64, "command": ["sleep", "900"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_undo(lambda: _drop_family(ecs, arn)))
    return arn


def _drop_family(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _launch(ctx, ec2, ssm, subnet: str, profile: str, cluster: str) -> str:
    """One tagged t3.micro that joins ``cluster`` through its agent; its instance id."""
    ami = ssm.get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id")["Parameter"]["Value"]
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    pause = 2.0
    for attempt in range(10):
        try:
            iid = ec2.run_instances(
                ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile}, UserData=user_data,
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": True}],
                MetadataOptions={"HttpTokens": "required"},
                InstanceInitiatedShutdownBehavior="terminate",
                TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG},
                                   {"ResourceType": "volume", "Tags": _TAG}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not usable by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(_undo(lambda: _terminate(ec2, iid), "InvalidInstanceID.NotFound"))
    return iid


def _terminate(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _poll(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"],
          lambda state: state == "terminated", budget_s=400, what=f"instance {iid} terminating")


def _joined(ctx, ecs, cluster: str, iid: str) -> dict:
    """The ACTIVE, connected container instance that ``iid`` registered in ``cluster``."""

    def read():
        arns = [a for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
                for a in page["containerInstanceArns"]]
        if not arns:
            return None
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
        return next((c for c in found if c["ec2InstanceId"] == iid), None)

    ci = _poll(read, lambda c: c is not None and c["status"] == "ACTIVE" and c["agentConnected"],
               budget_s=_within(ctx, 480), what=f"the instance joining cluster {cluster}")
    arn = ci["containerInstanceArn"]
    ctx.on_cleanup(_undo(lambda: ecs.deregister_container_instance(cluster=cluster, containerInstance=arn,
                                                                    force=True), "ClusterNotFoundException"))
    return ci


def _stop_all(ecs, cluster: str, arns: list) -> None:
    """Stop ``arns`` and wait until each is STOPPED."""
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn)
    if arns:
        _poll(lambda: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]],
              lambda states: states == ["STOPPED"] * len(arns), budget_s=300, what="the tasks stopping")


def _memory(ci: dict, which: str) -> int:
    return next(r["integerValue"] for r in ci[which] if r["name"] == "MEMORY")


def _bare_arn(ci_arn: str) -> str:
    """The container instance ARN with its cluster segment dropped."""
    prefix, _, rest = ci_arn.partition(":container-instance/")
    return f"{prefix}:container-instance/{rest.rsplit('/', 1)[-1]}"


def _tasks_by(ecs, cluster: str, started_by: str) -> list:
    return sorted(a for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, startedBy=started_by)
                  for a in page["taskArns"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RunTask with more copies than one instance's memory holds places as many as fit there and
    reports the rest as RESOURCE:MEMORY on that instance; freeing one copy's memory admits one more."""
    ec2, ecs = ctx.client("ec2"), ctx.client("ecs")
    subnet = _network(ctx, ec2)
    profile = _instance_profile(ctx, ctx.client("iam"))
    cluster = _cluster(ctx, ecs, "sim2real-fit-")
    iid = _launch(ctx, ec2, ctx.client("ssm"), subnet, profile, cluster)
    host = _joined(ctx, ecs, cluster, iid)
    host_arn, total = host["containerInstanceArn"], _memory(host, "registeredResources")

    share = total // 2 - 16
    family = _family(ctx, ecs, memory=share)
    marker = ctx.unique_name("sim2real-three-")
    batch = ecs.run_task(cluster=cluster, taskDefinition=family, launchType="EC2", count=3, startedBy=marker)
    placed = sorted(t["taskArn"] for t in batch["tasks"])
    ctx.on_cleanup(lambda a=list(placed): _stop_all(ecs, cluster, a))
    assert [t["containerInstanceArn"] for t in batch["tasks"]] == [host_arn, host_arn], (
        f"expected two copies on the only instance, got {batch['tasks']!r}")
    short = f"Insufficient memory available ({share} requested, {total - 2 * share} available)."
    expected = [{"arn": _bare_arn(host_arn), "reason": "RESOURCE:MEMORY", "detail": short}]
    assert batch["failures"] == expected, (
        f"expected the copy that does not fit refused as RESOURCE:MEMORY on the instance, got {batch['failures']!r}")
    listed = _poll(lambda: _tasks_by(ecs, cluster, marker), lambda v: v == placed,
                   budget_s=_within(ctx, 60), what="ListTasks showing the two placed copies")
    assert listed == placed, f"ListTasks holds {listed!r}, expected the placed copies {placed!r}"

    def left() -> int:
        ci = ecs.describe_container_instances(cluster=cluster, containerInstances=[host_arn])["containerInstances"][0]
        return _memory(ci, "remainingResources")

    held = _poll(left, lambda v: v == total - 2 * share, budget_s=_within(ctx, 60),
                 what="the instance reserving the memory of two copies")
    assert held == total - 2 * share, f"remaining memory is {held}, expected {total - 2 * share} of {total}"

    _stop_all(ecs, cluster, placed[:1])
    freed = _poll(left, lambda v: v == total - share, budget_s=_within(ctx, 180),
                  what="the stopped copy releasing its memory")
    assert freed == total - share, f"remaining memory is {freed} after one stop, expected {total - share}"
    again = ecs.run_task(cluster=cluster, taskDefinition=family, launchType="EC2", count=1,
                         startedBy=ctx.unique_name("sim2real-one-"))
    refill = [t["taskArn"] for t in again["tasks"]]
    ctx.on_cleanup(lambda a=list(refill): _stop_all(ecs, cluster, a))
    assert again["failures"] == [], f"the freed memory still refused one copy: {again['failures']!r}"
    assert [t["containerInstanceArn"] for t in again["tasks"]] == [host_arn], (
        f"expected the copy on the instance whose memory was freed, got {again['tasks']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
