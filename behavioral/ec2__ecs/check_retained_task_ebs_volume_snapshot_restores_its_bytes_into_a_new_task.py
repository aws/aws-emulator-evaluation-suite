"""retained-task-ebs-volume-snapshot-restores-its-bytes-into-a-new-task."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retained-task-ebs-volume-snapshot-restores-its-bytes-into-a-new-task"
GROUP = "task-managed-ebs"
SERVICES = ["ec2", "ecs"]

# AWS-published Amazon Linux base image, pinned by digest; the task only runs shell built-ins.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_MOUNT = "/data"
_MISMATCH_EXIT = 7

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
        volumeConfigurations=[{"name": "data", "managedEBSVolume": volume}],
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


def _task(ecs, cluster, arn) -> dict:
    return ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0]


def _stopped(ecs, cluster, arn) -> dict:
    return _poll(lambda: (lambda t: t if t["lastStatus"] == "STOPPED" else None)(
        _task(ecs, cluster, arn)), "the task to stop", 600)


def _volumes_tagged(ec2, value: str) -> list[dict]:
    return ec2.describe_volumes(
        Filters=[{"Name": "tag:sim2real-run", "Values": [value]}])["Volumes"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A task volume kept by deleteOnTermination=false survives as an available EBS volume whose
    snapshot, given as snapshotId to a later RunTask, attaches a new volume holding the same bytes.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_TaskManagedEBSVolumeConfiguration.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    run_tag = ctx.unique_name("sim2real-ebsrun-")
    probe = ctx.unique_name("payload-")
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
        volumes=[{"name": "data", "configuredAtLaunch": True}],
        containerDefinitions=[{
            "name": "disk", "image": _IMAGE, "essential": True,
            "command": ["sh", "-c", "exit 0"],
            "mountPoints": [{"sourceVolume": "data", "containerPath": _MOUNT}],
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        ecs.delete_task_definitions(taskDefinitions=[td_arn])

    ctx.on_cleanup(_drop_td)
    # fixed-wait: a new role exposes no signal that ECS can assume it yet.
    time.sleep(10)

    def _volume_tags(suffix):
        return [{"resourceType": "volume", "tags": [
            {"key": "sim2real", "value": CHECK}, {"key": "sim2real-run", "value": run_tag + suffix}]}]

    writer = _start(
        ctx, ecs, cluster, family, subnet, sg,
        f"printf %s {probe} > {_MOUNT}/probe.txt && sync && "
        f"test \"$(cat {_MOUNT}/probe.txt)\" = {probe}",
        {"roleArn": role_arn, "sizeInGiB": 1, "volumeType": "gp3", "filesystemType": "ext4",
         "terminationPolicy": {"deleteOnTermination": False},
         "tagSpecifications": _volume_tags("-kept")},
    )
    first = _stopped(ecs, cluster, writer)
    first_exit = first["containers"][0].get("exitCode")
    assert first_exit == 0, (
        f"the writer task should exit 0 after writing to {_MOUNT}, got {first_exit!r} "
        f"({first.get('stoppedReason')!r})")

    kept = _poll(lambda: [v for v in _volumes_tagged(ec2, run_tag + "-kept")
                          if v["State"] == "available"],
                 "the retained volume to be detached and available", 300)
    assert len(kept) == 1, f"expected one retained volume for the writer task, got {len(kept)}"
    kept_id = kept[0]["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=kept_id), "InvalidVolume.NotFound"))
    assert kept[0]["Size"] == 1 and kept[0]["VolumeType"] == "gp3", (
        f"retained volume is {kept[0]['Size']!r} GiB {kept[0]['VolumeType']!r}, asked 1 GiB gp3")
    assert kept[0].get("Attachments", []) == [], (
        f"a retained volume of a stopped task should be detached: {kept[0].get('Attachments')!r}")

    snap = ec2.create_snapshot(VolumeId=kept_id, Description="sim2real retained task volume",
                               TagSpecifications=[{"ResourceType": "snapshot",
                                                   "Tags": _ec2_tags(ctx, run_tag)}])["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snap),
                             "InvalidSnapshot.NotFound"))
    _poll(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
          == "completed", "the snapshot to complete", 900)

    reader = _start(
        ctx, ecs, cluster, family, subnet, sg,
        f"if test \"$(cat {_MOUNT}/probe.txt)\" = {probe}; then rc=0; "
        f"else rc={_MISMATCH_EXIT}; fi; sleep 60; exit $rc",
        {"roleArn": role_arn, "snapshotId": snap, "volumeType": "gp3", "filesystemType": "ext4",
         "tagSpecifications": _volume_tags("-restored")},
    )
    running = _poll(lambda: (lambda t: t if t["lastStatus"] in ("RUNNING", "STOPPED") else None)(
        _task(ecs, cluster, reader)), "the reader task to run", 600)
    assert running["lastStatus"] == "RUNNING", (
        f"the reader task stopped before running: {running.get('stoppedReason')!r}")
    restored = _poll(lambda: [v for v in _volumes_tagged(ec2, run_tag + "-restored")
                              if v["State"] == "in-use"], "the restored volume to attach", 120)
    assert len(restored) == 1, f"expected one volume attached to the reader, got {len(restored)}"
    restored_id = restored[0]["VolumeId"]
    assert restored_id != kept_id, "the reader task should get a new volume, not the retained one"
    assert restored[0].get("SnapshotId") == snap, (
        f"restored volume came from snapshot {restored[0].get('SnapshotId')!r}, not the one given")
    assert restored[0]["Size"] == 1, (
        f"with no sizeInGiB the volume takes the snapshot's 1 GiB, got {restored[0]['Size']!r}")

    second = _stopped(ecs, cluster, reader)
    second_exit = second["containers"][0].get("exitCode")
    assert second_exit == 0, (
        f"the reader task should read back the writer's bytes and exit 0, got {second_exit!r} "
        f"({_MISMATCH_EXIT} means the restored file differs or is missing)")

    # The default termination policy deletes the restored volume once its task stops; a tag
    # filter lists a deleted volume as deleted or not at all, never as an error.
    _poll(lambda: None if [v for v in _volumes_tagged(ec2, run_tag + "-restored")
                           if v["State"] != "deleted"] else "gone",
          "the restored volume to be deleted after its task stopped", 300)
    still_kept = ec2.describe_volumes(VolumeIds=[kept_id])["Volumes"][0]["State"]
    assert still_kept == "available", (
        f"the retained volume should stay available beside the deleted one, got {still_kept!r}")
    _wait_enis_released(ec2, subnet)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
