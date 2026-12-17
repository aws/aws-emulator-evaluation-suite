"""run-task-volume-configuration-for-a-volume-not-configured-at-launch-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-volume-configuration-for-a-volume-not-configured-at-launch-rejected"
GROUP = "task-managed-ebs"
SERVICES = ["ec2", "ecs"]

# AWS-published Amazon Linux base image, pinned by digest; the task only runs shell built-ins.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_MOUNT = "/data"
_VOLUME = "data"
_FIXED_VOLUME = "scratch"
_EXPECTED = (
    "InvalidParameterException",
    f"The volume name '{_FIXED_VOLUME}' in your request does not have a matching volume in your "
    "Task Definition that is configurable at launch.",
)

# The EC2 calls ECS makes with the infrastructure role to manage a task's volume.
_VOLUME_ROLE_ACTIONS = [
    "ec2:CreateVolume", "ec2:CreateTags", "ec2:AttachVolume", "ec2:DetachVolume",
    "ec2:DeleteVolume", "ec2:DescribeVolumes", "ec2:DescribeAvailabilityZones",
    "ec2:DescribeInstances",
]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, what: str, budget_s: float):
    """Return ``read()``'s first truthy value, backing off from 2 s; raise after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _ec2_tags(ctx, name: str) -> list[dict]:
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]


def _volume_role(ctx, run_tag: str) -> str:
    """An ECS infrastructure role that may manage EBS volumes, deleted once its volumes are gone."""
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-ebsrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        # ECS deletes a task's volume after the task stops; keep its role until that is done.
        _poll(lambda: None if [v for v in ec2.describe_volumes(Filters=[
            {"Name": "tag:sim2real-run", "Values": [run_tag + "*"]}])["Volumes"]
            if v["State"] != "deleted"] else "gone", "volumes using the role to go", 240)
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="volumes"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    iam.put_role_policy(RoleName=name, PolicyName="volumes", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _VOLUME_ROLE_ACTIONS, "Resource": "*"}]}))
    return arn


def _network(ctx) -> tuple[str, str, str]:
    """A VPC with one public subnet (internet gateway egress only) and an ingress-free group."""
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-xsvc-ebsnet-")
    vpc = ec2.create_vpc(CidrBlock="10.82.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _ec2_tags(ctx, base)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": _ec2_tags(ctx, base)}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reports no available Availability Zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.82.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet",
                                                   "Tags": _ec2_tags(ctx, base)}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": _ec2_tags(ctx, base)}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(GroupName=base, Description="sim2real task group, no ingress",
                                   VpcId=vpc, TagSpecifications=[
                                       {"ResourceType": "security-group",
                                        "Tags": _ec2_tags(ctx, base)}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))
    return vpc, subnet, sg


def _wait_enis_released(ec2, subnet: str) -> None:
    """Wait until the stopped tasks' network interfaces have left the subnet."""
    _poll(lambda: None if ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"] else "empty",
        "task network interfaces to be released", 300)


def _start(ctx, ecs, cluster, family, subnet, sg, script, volume) -> str:
    """Run one Fargate task with ``script`` and the managed volume ``volume``; return its ARN."""
    resp = ecs.run_task(
        cluster=cluster, taskDefinition=family, launchType="FARGATE", count=1,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}},
        overrides={"containerOverrides": [{"name": "disk", "command": ["sh", "-c", script]}]},
        volumeConfigurations=[{"name": _VOLUME, "managedEBSVolume": volume}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    assert not resp["failures"] and len(resp["tasks"]) == 1, (
        f"RunTask did not start exactly one task: failures={resp['failures']!r}")
    arn = resp["tasks"][0]["taskArn"]

    def _stop() -> None:
        _teardown(lambda: ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup"),
                  "InvalidParameterException")()
        ecs.get_waiter("tasks_stopped").wait(cluster=cluster, tasks=[arn],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    ctx.on_cleanup(_stop)
    return arn


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call()`` raises; raise if it succeeds."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: tasks={len(resp.get('tasks', []))} "
                         f"failures={resp.get('failures')!r}")


def _task(ecs, cluster, arn) -> dict:
    return ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0]


def _stopped(ecs, cluster, arn) -> dict:
    return _poll(lambda: (lambda t: t if t["lastStatus"] == "STOPPED" else None)(
        _task(ecs, cluster, arn)), "the task to stop", 600)


def _volumes_tagged(ec2, value: str) -> list[dict]:
    return ec2.describe_volumes(
        Filters=[{"Name": "tag:sim2real-run", "Values": [value]}])["Volumes"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RunTask refuses a managed EBS volume aimed at a task-definition volume that is not
    configuredAtLaunch, starting no task and no volume; aimed at the configurable one it runs.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_TaskManagedEBSVolumeConfiguration.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    run_tag = ctx.unique_name("sim2real-ebsrun-")
    role_arn = _volume_role(ctx, run_tag)
    _vpc, subnet, sg = _network(ctx)

    cluster = ctx.unique_name("sim2real-xsvc-ebs-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster),
                             "ClusterNotFoundException"))
    family = ctx.unique_name("sim2real-xsvc-ebstd-")
    td_arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
        cpu="256", memory="512",
        runtimePlatform={"operatingSystemFamily": "LINUX", "cpuArchitecture": "X86_64"},
        volumes=[{"name": _VOLUME, "configuredAtLaunch": True}, {"name": _FIXED_VOLUME}],
        containerDefinitions=[{
            "name": "disk", "image": _IMAGE, "essential": True,
            "command": ["sh", "-c", "exit 0"],
            "mountPoints": [{"sourceVolume": _VOLUME, "containerPath": _MOUNT},
                            {"sourceVolume": _FIXED_VOLUME, "containerPath": "/scratch"}],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        ecs.delete_task_definitions(taskDefinitions=[td_arn])

    ctx.on_cleanup(_drop_td)
    # fixed-wait: a new role exposes no signal that ECS can assume it yet.
    time.sleep(10)

    def _volume(suffix, **size):
        return {"roleArn": role_arn, "volumeType": "gp3", "filesystemType": "ext4", **size,
                "tagSpecifications": [{"resourceType": "volume", "tags": [
                    {"key": "sim2real", "value": CHECK},
                    {"key": "sim2real-run", "value": run_tag + suffix}]}]}

    network = {"awsvpcConfiguration": {
        "subnets": [subnet], "securityGroups": [sg], "assignPublicIp": "ENABLED"}}
    got = _refusal(lambda: ecs.run_task(
        cluster=cluster, taskDefinition=family, launchType="FARGATE", count=1,
        networkConfiguration=network,
        volumeConfigurations=[{"name": _FIXED_VOLUME,
                               "managedEBSVolume": _volume("-fixed", sizeInGiB=1)}],
        tags=[{"key": "sim2real", "value": CHECK}]))
    assert got == _EXPECTED, (
        f"configuring a volume fixed in the task definition gave {got!r}, want {_EXPECTED!r}")
    listed = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
    listed += ecs.list_tasks(cluster=cluster, desiredStatus="STOPPED")["taskArns"]
    assert listed == [], f"the refused RunTask still left {len(listed)} task(s) in the cluster"
    fixed = _volumes_tagged(ec2, run_tag + "-fixed")
    assert fixed == [], f"the refused RunTask still created {len(fixed)} volume(s)"

    control = _start(ctx, ecs, cluster, family, subnet, sg, "exit 0", _volume("-sized", sizeInGiB=1))
    done = _stopped(ecs, cluster, control)
    exit_code = done["containers"][0].get("exitCode")
    assert exit_code == 0, (
        f"the control task configuring {_VOLUME!r} should run and exit 0, got {exit_code!r} "
        f"({done.get('stoppedReason')!r})")
    _poll(lambda: None if [v for v in _volumes_tagged(ec2, run_tag + "-sized")
                           if v["State"] != "deleted"] else "gone",
          "the control task's volume to be deleted after it stopped", 300)
    _wait_enis_released(ec2, subnet)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
