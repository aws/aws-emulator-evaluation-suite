"""run-task-volume-configuration-for-an-undeclared-volume-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-volume-configuration-for-an-undeclared-volume-rejected"
GROUP = "ebs-volumes"
SERVICES = ["ec2", "ecs"]

# AWS-published Amazon Linux base, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_MARK = "sim2real"
_SIZE = 3
_TASK_ARN = "arn:aws:ecs:*:*:task/*"
# What ECS needs to create, attach, detach and delete the volume of a task it launches.
_VOLUME_INFRA = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["ec2:CreateVolume", "ec2:CreateTags"], "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:RequestTag/AmazonECSCreated": _TASK_ARN},
                       "StringEquals": {"aws:RequestTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"], "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["ec2:AttachVolume", "ec2:DetachVolume"], "Resource": "arn:aws:ec2:*:*:instance/*"},
        {"Effect": "Allow", "Action": "ec2:DeleteVolume", "Resource": "arn:aws:ec2:*:*:volume/*",
         "Condition": {"ArnLike": {"aws:ResourceTag/AmazonECSCreated": _TASK_ARN},
                       "StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Resource": "*",
         "Action": ["ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones", "ec2:DescribeInstances"]},
    ],
}
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


def _gone(undo, *missing: str):
    """A teardown calling ``undo``; only the resource's own not-found codes count as done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _until(ctx, read, ok, what: str, cap_s: float):
    """Read until ``ok`` holds, within ``cap_s`` and the time the runner leaves; raise otherwise."""
    left = ctx.time_left()
    end = time.monotonic() + (min(cap_s, left - 30) if left else cap_s)
    pause, last = 1.0, None
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"gave up waiting for {what}; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _role(ctx, iam, label: str, principal: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-ebsnv-{label}-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": _MARK, "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _public_subnet(ctx, ec2) -> tuple[str, str, str]:
    """One subnet routed to an internet gateway so the task can pull its image; its group admits nothing."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": _MARK, "Value": CHECK}]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_gone(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                         "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.8.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_gone(lambda: ec2.disassociate_route_table(AssociationId=assoc), "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-ebsnv-"), VpcId=vpc,
                                   Description="sim2real task with no inbound rule",
                                   TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    return vpc, subnet, sg


def _interfaces_released(ctx, ec2, vpc: str) -> None:
    """Wait until the task's network interface has left the VPC."""
    _until(ctx, lambda: ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc]}])
           ["NetworkInterfaces"], lambda left: not left, "the task's interface to be released", 600)


def _stop_task(ctx, ecs, cluster: str, arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _until(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"],
           lambda t: not t or t[0]["lastStatus"] == "STOPPED", "the task to stop", 600)


def _refusal(call) -> tuple[str, str]:
    """The code and message ``call`` is refused with; an acceptance raises, naming what came back."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {made!r}")


def _run_task(ctx, ecs, request: dict) -> dict:
    """RunTask, retried only while the new infrastructure role has not reached ECS."""
    for attempt in range(10):
        try:
            resp = ecs.run_task(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidParameterException" or "assume" not in err["Message"].lower():
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        assert resp["failures"] == [], f"RunTask reported failures {resp['failures']!r}"
        return resp["tasks"][0]
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AmazonECSTaskExecutionRolePolicy",
)
def run(ctx) -> None:
    """RunTask refuses a volume configuration naming a volume the task definition does not declare,
    starting no task and creating no volume, while the declared name runs with its volume attached.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ebs-volumes.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    infra_name, infra_arn = _role(ctx, iam, "infra", "ecs.amazonaws.com")
    iam.put_role_policy(RoleName=infra_name, PolicyName="task-volumes", PolicyDocument=json.dumps(_VOLUME_INFRA))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=infra_name, PolicyName="task-volumes"),
                         "NoSuchEntity"))
    exec_name, exec_arn = _role(ctx, iam, "exec", "ecs-tasks.amazonaws.com")
    iam.attach_role_policy(RoleName=exec_name, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_gone(lambda: iam.detach_role_policy(RoleName=exec_name, PolicyArn=_EXEC_POLICY), "NoSuchEntity"))

    vpc, subnet, sg = _public_subnet(ctx, ec2)
    ctx.on_cleanup(lambda: _interfaces_released(ctx, ec2, vpc), holds_earlier=True)

    cluster = ctx.unique_name("sim2real-ebsnv-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": _MARK, "value": CHECK}])
    ctx.on_cleanup(_gone(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ebsnv-"), networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512", executionRoleArn=exec_arn,
        volumes=[{"name": "scratch", "configuredAtLaunch": True}],
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "essential": True, "command": ["sleep", "900"],
            "mountPoints": [{"sourceVolume": "scratch", "containerPath": "/scratch"}],
        }],
        tags=[{"key": _MARK, "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[td]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=td))

    def request(volume: str, label: str) -> dict:
        return {
            "cluster": cluster, "taskDefinition": td, "launchType": "FARGATE", "count": 1,
            "networkConfiguration": {"awsvpcConfiguration": {
                "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
            "volumeConfigurations": [{"name": volume, "managedEBSVolume": {
                "roleArn": infra_arn, "sizeInGiB": _SIZE, "volumeType": "gp3",
                "tagSpecifications": [{"resourceType": "volume", "tags": [{"key": _MARK, "value": label}]}]}}],
            "tags": [{"key": _MARK, "value": CHECK}],
        }

    control = _run_task(ctx, ecs, request("scratch", f"{cluster}-control"))["taskArn"]
    ctx.on_cleanup(lambda: _stop_task(ctx, ecs, cluster, control))

    refused_label = f"{cluster}-refused"
    got = _refusal(lambda: ecs.run_task(**request("archive", refused_label)))
    want = ("InvalidParameterException", "The volume name 'archive' in your request does not have a matching "
            "volume in your Task Definition that is configurable at launch.")
    assert got == want, f"a configuration for an undeclared volume gave {got!r}"

    running = _until(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=[control])["tasks"][0],
                     lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"), "the control task to run", 600)
    ebs = [a["status"] for a in running["attachments"] if a["type"] == "AmazonElasticBlockStorage"]
    assert (running["lastStatus"], ebs) == ("RUNNING", ["ATTACHED"]), (
        f"the control task reads {running['lastStatus']!r} with EBS attachments {ebs!r}"
    )
    listed = [arn for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster) for arn in page["taskArns"]]
    assert listed == [control], f"the cluster lists {len(listed)} tasks, expected only the control"
    stray = ec2.describe_volumes(Filters=[{"Name": f"tag:{_MARK}", "Values": [refused_label]}])["Volumes"]
    assert stray == [], f"EC2 holds {len(stray)} volume(s) for the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
