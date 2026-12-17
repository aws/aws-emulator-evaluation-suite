"""deregistered-container-instance-leaves-its-ec2-instance-running."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregistered-container-instance-leaves-its-ec2-instance-running"
GROUP = "container-instances"
SERVICES = ["ec2", "ecs"]

_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_INSTANCE_TYPE = "t3.micro"
_MARK = {"Key": "sim2real", "Value": "deregistered-instance-keeps-running"}

_AGENT_ACTIONS = [
    "ecs:RegisterContainerInstance",
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:StartTelemetrySession",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:UpdateContainerInstancesState",
]


def _wait_for(read, done, budget_s, pause_s=2.0, label="condition"):
    """Read until ``done(value)`` holds; raise with the last value once ``budget_s`` is spent."""
    stop_at = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"{label} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _undo(action, *gone_codes):
    """A teardown step that tolerates only the resource's own not-found codes."""

    def step():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return step


def _cluster_arns(ecs, cluster):
    arns = []
    for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster):
        arns.extend(page["containerInstanceArns"])
    return arns


def _instance_state(ec2, instance_id):
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0]["State"]["Name"]


def _agent_role(ctx, iam, name):
    """An EC2-trusted role and instance profile carrying only what the container agent calls."""
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[_MARK],
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="agent",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"),
                         "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[_MARK])
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                         "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))


def _launch(ec2, profile, image_id, subnet_id, group_id, cluster, name):
    """RunInstances, retried only while the new instance profile is not yet visible to EC2."""
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=image_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                    "Groups": [group_id], "AssociatePublicIpAddress": True}],
                MetadataOptions={"HttpTokens": "required"},
                UserData=user_data,
                TagSpecifications=[
                    {"ResourceType": kind, "Tags": [_MARK, {"Key": "Name", "Value": name}]}
                    for kind in ("instance", "volume", "network-interface")
                ],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _terminate(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _delete_group(ec2, group_id):
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drop_cluster(ecs, cluster):
    """Force out any instance still registered, then delete the cluster."""
    for arn in _cluster_arns(ecs, cluster):
        ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)
    ecs.delete_cluster(cluster=cluster)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deregistering a container instance takes it out of its cluster but leaves the EC2
    instance behind it running: ECS lists it no more and reports it INACTIVE, EC2 still runs it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeregisterContainerInstance.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-dereg-")
    net = ctx.network()

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no subnet zone offers {_INSTANCE_TYPE}: zones {net.availability_zones!r}"
    subnet_id = net.subnets[zones[0]]

    _agent_role(ctx, iam, name)

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real container instance, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_MARK]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group_id))

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": name}])
    ctx.on_cleanup(_undo(lambda: _drop_cluster(ecs, name), "ClusterNotFoundException"))

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance_id = _launch(ec2, name, image_id, subnet_id, group_id, name, name)
    ctx.on_cleanup(_undo(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    def registered():
        arns = _cluster_arns(ecs, name)
        if not arns:
            return []
        return ecs.describe_container_instances(cluster=name, containerInstances=arns)[
            "containerInstances"]

    joined = _wait_for(registered, lambda rows: any(
        r["ec2InstanceId"] == instance_id and r["status"] == "ACTIVE" for r in rows),
        480, pause_s=2.0, label="the EC2 instance registering ACTIVE in the cluster")
    mine = [r for r in joined if r["ec2InstanceId"] == instance_id]
    assert len(mine) == 1, f"expected one container instance for the EC2 instance, got {len(mine)}"
    arn = mine[0]["containerInstanceArn"]
    assert mine[0]["runningTasksCount"] == 0, (
        f"the new container instance runs {mine[0]['runningTasksCount']} task(s), expected 0")

    out = ecs.deregister_container_instance(cluster=name, containerInstance=arn)[
        "containerInstance"]
    assert out["containerInstanceArn"] == arn, "deregistration answered for another instance"
    assert out["ec2InstanceId"] == instance_id, (
        "deregistration reported a different EC2 instance id than the one registered")
    assert out["status"] == "INACTIVE", f"deregistered instance status {out['status']!r}"

    remaining = _wait_for(lambda: _cluster_arns(ecs, name), lambda arns: arn not in arns, 120,
                          label="the cluster no longer listing the deregistered instance")
    assert arn not in remaining, "the cluster still lists the deregistered container instance"

    described = ecs.describe_container_instances(cluster=name, containerInstances=[arn])
    statuses = [r["status"] for r in described["containerInstances"]]
    assert statuses == ["INACTIVE"], (
        f"describing the deregistered instance gave statuses {statuses!r} and failures "
        f"{[f.get('reason') for f in described['failures']]!r}, expected one INACTIVE row")

    # Three reads a few seconds apart: deregistration must not start a stop or a terminate.
    # fixed-wait: a freeze detector over identical reads, not a wait for a condition.
    states = []
    for _ in range(3):
        states.append(_instance_state(ec2, instance_id))
        time.sleep(2)
    assert states == ["running", "running", "running"], (
        f"the EC2 instance left running after deregistration read {states!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
