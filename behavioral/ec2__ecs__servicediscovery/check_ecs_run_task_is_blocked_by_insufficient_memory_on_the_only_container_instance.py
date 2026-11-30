"""ecs-run-task-is-blocked-by-insufficient-memory-on-the-only-container-instance."""

from __future__ import annotations

import time
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-run-task-is-blocked-by-insufficient-memory-on-the-only-container-instance"
GROUP = "ecs-on-ec2-rejection"
SERVICES = ['ec2', 'ecs']


#: Poll deadline in seconds for the EC2 -> ECS-agent registration chain, which takes ~25-50 s from
#: RunInstances to an ACTIVE container instance with its agent connected.
_ECS_CAPACITY_DEADLINE_S = 420


def _stop_task(ctx, cluster: str, task_arn: str) -> None:
    try:
        ctx.client("ecs").stop_task(cluster=cluster, task=task_arn, reason="sim2real teardown")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidParameterException",
                                                 "ClusterNotFoundException"):
            raise RuntimeError(f"could not stop task {task_arn}: {exc}") from exc


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _cluster(ctx) -> str:
    """An empty ECS cluster, with its delete registered immediately.

    The delete retries because a cluster still holding an ACTIVE service raises
    ClusterContainsServicesException."""
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-behav-ecs-cl-")
    ecs.create_cluster(clusterName=name)
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))
    return name


def _delete_cluster(ctx, name: str) -> None:
    ecs = ctx.client("ecs")
    for _ in range(12):
        try:
            for arn in ecs.list_container_instances(cluster=name)["containerInstanceArns"]:
                ecs.deregister_container_instance(cluster=name, containerInstance=arn, force=True)
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundException":
                return
            time.sleep(10)
    raise RuntimeError(f"could not delete ECS cluster {name}")


def _task_definition(ctx, memory: int = 128) -> tuple[str, str]:
    """A bridge/EC2 task definition running nginx from public ECR; returns (family, containerName).

    hostPort 0 asks ECS for an ephemeral host port."""
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.30",
            "essential": True, "cpu": 128, "memory": memory,
            "portMappings": [{"containerPort": 80, "hostPort": 0, "protocol": "tcp"}],
        }],
    )
    ctx.on_cleanup(lambda: _drop_task_definitions(ctx, family))
    return family, container


def _drop_task_definitions(ctx, family: str) -> None:
    ecs = ctx.client("ecs")
    try:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
            for arn in page["taskDefinitionArns"]:
                ecs.deregister_task_definition(taskDefinition=arn)
                ecs.delete_task_definitions(taskDefinitions=[arn])
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not drop task definitions for {family}: {exc}") from exc


def _own_network(ctx, cidr: str) -> dict:
    """A tagged VPC with one public subnet behind an internet gateway in an AZ offering t3.micro.

    The container instance reaches ECS and public ECR with no NAT gateway. Called first in run(),
    so its teardown runs last, after the instance is terminated."""
    ec2 = ctx.client("ec2")
    want = "t3.micro"
    # An omitted AvailabilityZone lets AWS pick one that need not offer the instance type.
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"

    tags = [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-ecsec2-vpc-")}]
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    # A private DNS namespace needs both DNS attributes on the VPC it is bound to.
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=cidr.replace(".0.0/16", ".1.0/24"), AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tags}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    rt = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    ec2.create_route(RouteTableId=rt[0]["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    return {"vpc": vpc, "subnet": subnet}


def _delete_with_retry(fn, timeout_s: float = 600.0) -> None:
    """Retry a network delete while an ENI is released (DependencyViolation); raise otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(15)


def _ec2_capacity(ctx, cluster: str, net: dict) -> dict:
    """One t3.micro registered into the cluster as an ECS container instance.

    Plain RunInstances, not an ASG and capacity provider: launchType=EC2 only needs a registered
    container instance."""
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    want = "t3.micro"

    # Resolve the ECS-optimized AMI at run time; a fixed AMI id goes stale.
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id",
    )["Parameter"]["Value"]

    profile = _instance_profile(ctx)
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"

    # A fresh instance profile is not immediately usable by RunInstances (InvalidParameterValue for
    # ~10 s) and IAM exposes no condition to poll, so retry at first use.
    instance_id = None
    last = None
    budget = 120.0
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, left)
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        try:
            instance_id = ec2.run_instances(
                ImageId=image, InstanceType=want, MinCount=1, MaxCount=1,
                SubnetId=net["subnet"], IamInstanceProfile={"Name": profile},
                UserData=user_data,
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "Name", "Value": cluster},
                    {"Key": "sim2real", "Value": "behav-ecs-on-ec2"}]}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            time.sleep(2)
    assert instance_id, f"RunInstances never succeeded; last error was {last!r}"
    ctx.on_cleanup(lambda: _terminate(ctx, instance_id))

    arn = _poll(
        lambda: (ecs.list_container_instances(cluster=cluster)["containerInstanceArns"] or [None])[0],
        lambda a: a is not None,
        timeout_s=_ECS_CAPACITY_DEADLINE_S, interval_s=5.0,
        description=f"instance {instance_id} registered into cluster {cluster} as a container "
                    f"instance",
    )
    described = _poll(
        lambda: ecs.describe_container_instances(
            cluster=cluster, containerInstances=[arn])["containerInstances"][0],
        lambda d: d["status"] == "ACTIVE" and d["agentConnected"],
        timeout_s=_ECS_CAPACITY_DEADLINE_S, interval_s=5.0,
        description="the container instance is ACTIVE with its agent connected",
    )
    private_ip = ec2.describe_instances(InstanceIds=[instance_id])[
        "Reservations"][0]["Instances"][0]["PrivateIpAddress"]
    return {"instance_id": instance_id, "container_instance_arn": arn, "private_ip": private_ip,
            "registered": {r["name"]: r.get("integerValue") for r in
                           described["registeredResources"]}}


def _instance_profile(ctx) -> str:
    """An instance profile carrying AmazonEC2ContainerServiceforEC2Role.

    Teardown runs in reverse dependency order: role out of the profile, policy off the role."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-ecsec2-")
    policy = "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role"
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(lambda: _drop_role(ctx, name, policy))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    iam.create_instance_profile(InstanceProfileName=name)
    ctx.on_cleanup(lambda: _drop_instance_profile(ctx, name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


def _drop_instance_profile(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_instance_profile(InstanceProfileName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete instance profile {name}: {exc}") from exc


def _drop_role(ctx, name: str, policy: str) -> None:
    iam = ctx.client("iam")
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=policy)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"could not delete role {name}: {exc}") from exc


def _terminate(ctx, instance_id: str) -> None:
    """Terminate and WAIT: delete_cluster cannot drop a container instance whose host is alive."""
    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _poll(
            lambda: ec2.describe_instances(InstanceIds=[instance_id])[
                "Reservations"][0]["Instances"][0]["State"]["Name"],
            lambda s: s == "terminated",
            timeout_s=300.0, interval_s=5.0, description=f"{instance_id} terminated",
        )
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidInstanceID.NotFound",)
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"could not terminate {instance_id}: {exc}") from exc


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """RunTask asking more memory than the only container instance has returns 200 with a
    RESOURCE:MEMORY failure on that instance and no task, while a right-sized definition places on
    the same instance, proving the refusal is about the request and not an empty cluster."""
    net = _own_network(ctx, "10.184.0.0/16")
    ecs = ctx.client("ecs")
    cluster = _cluster(ctx)
    small_family, _ = _task_definition(ctx, memory=128)
    oversized_family, _ = _task_definition(ctx, memory=8192)
    capacity = _ec2_capacity(ctx, cluster, net)
    registered_memory = capacity["registered"]["MEMORY"]
    assert 128 < registered_memory < 8192, (
        f"the container instance registered {registered_memory!r} MiB of memory; this check needs "
        f"it to sit between the two task definitions' 128 and 8192"
    )

    placed = ecs.run_task(cluster=cluster, taskDefinition=small_family, count=1, launchType="EC2")
    assert placed["failures"] == [], (
        f"the right-sized control was refused: {placed['failures']!r}"
    )
    assert len(placed["tasks"]) == 1, (
        f"the control RunTask returned {len(placed['tasks'])} tasks: {placed['tasks']!r}"
    )
    control_arn = placed["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_task(ctx, cluster, control_arn))
    assert placed["tasks"][0]["containerInstanceArn"] == capacity["container_instance_arn"], (
        f"the control task placed on {placed['tasks'][0]['containerInstanceArn']!r}, expected "
        f"{capacity['container_instance_arn']!r}"
    )

    # RunTask does not raise on a placement refusal; it returns 200 with a failures entry.
    refused = ecs.run_task(cluster=cluster, taskDefinition=oversized_family, count=1,
                           launchType="EC2")
    assert refused["tasks"] == [], (
        f"RunTask placed {refused['tasks']!r} for a definition asking 8192 MiB of a "
        f"{registered_memory} MiB instance"
    )
    assert len(refused["failures"]) == 1, (
        f"RunTask returned {len(refused['failures'])} failures: {refused['failures']!r}, expected "
        f"exactly one"
    )
    failure = refused["failures"][0]
    assert failure["reason"] == "RESOURCE:MEMORY", (
        f"the failure reason is {failure.get('reason')!r}; real AWS reports the structured code "
        f"RESOURCE:MEMORY rather than free text or an exception"
    )
    instance_uuid = capacity["container_instance_arn"].rsplit("/", 1)[-1]
    assert failure["arn"].rsplit("/", 1)[-1] == instance_uuid, (
        f"the failure is attributed to {failure.get('arn')!r}, expected the container instance "
        f"that could not satisfy it ({capacity['container_instance_arn']!r})"
    )
    assert f"/{cluster}/" not in failure["arn"], (
        f"the failure arn is {failure['arn']!r}; real AWS reports the SHORT container-instance form "
        f"here, without the cluster segment that DescribeContainerInstances returns — parsed "
        f"structurally rather than compared whole for exactly that reason"
    )

    # Effect absent: the refused definition left no task behind, and the control is still there.
    running = ecs.list_tasks(cluster=cluster)["taskArns"]
    assert running == [control_arn], (
        f"ListTasks reports {running!r}; only the control task should exist, so the refused RunTask "
        f"created nothing and did not disturb the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
