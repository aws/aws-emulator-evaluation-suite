"""update-container-agent-on-al2-arm64-instance-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-container-agent-on-al2-arm64-instance-rejected"
GROUP = "container-agent"
SERVICES = ["ecs"]

_BUDGET_S = 1200
_TAG = [{"Key": "sim2real", "Value": "agent-update-arm64"}]
_ECS_TAG = [{"key": "sim2real", "value": "agent-update-arm64"}]
_AMI_PARAM = {
    "arm64": "/aws/service/ecs/optimized-ami/amazon-linux-2/arm64/recommended",
    "x86_64": "/aws/service/ecs/optimized-ami/amazon-linux-2/recommended",
}
_INSTANCE_TYPE = {"arm64": "t4g.micro", "x86_64": "t3.micro"}
_AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance",
            "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:StartTelemetrySession",
            "ecs:SubmitContainerStateChange", "ecs:SubmitTaskStateChange",
            "ecs:UpdateContainerInstancesState", "ecs:TagResource", "ec2:DescribeTags",
        ],
        "Resource": "*",
    }],
}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 240.0))


def _until(ctx, probe, what: str, cap_s: float):
    """Poll ``probe()`` until it returns something truthy, backing off from 2 s."""
    cap = _cap(ctx, cap_s)
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _outcome(fn):
    """``(code, message)`` of a refused call, or ``("accepted", status)`` when it succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "accepted", resp["containerInstance"].get("agentUpdateStatus")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _delete_group_once_free(ctx, ec2, sg: str, subnet: str) -> None:
    """Wait for the terminated instances' interfaces to leave the subnet, then delete the group."""
    _until(ctx, lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
        "instance network interfaces being released", 300)
    ec2.delete_security_group(GroupId=sg)


def _drop_cluster(ecs, cluster: str) -> None:
    """Deregister whatever container instance joined, then delete the cluster."""
    for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster):
        for ci in page["containerInstanceArns"]:
            ecs.deregister_container_instance(cluster=cluster, containerInstance=ci, force=True)
    ecs.delete_cluster(cluster=cluster)


def _registered(ecs, cluster: str) -> dict:
    """Connected container instances that report their agent version, keyed by architecture."""
    arns = [a for p in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
            for a in p["containerInstanceArns"]]
    if not arns:
        return {}
    found = {}
    for ci in ecs.describe_container_instances(cluster=cluster, containerInstances=arns)[
            "containerInstances"]:
        arch = {a["name"]: a.get("value") for a in ci.get("attributes", [])}.get(
            "ecs.cpu-architecture")
        version = ci.get("versionInfo", {}).get("agentVersion")
        if ci.get("agentConnected") and ci.get("status") == "ACTIVE" and arch and version:
            found[arch] = ci
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateContainerAgent is refused for an instance on the Amazon Linux 2 (arm64) ECS-optimized
    AMI, while an x86_64 instance on the recommended Amazon Linux 2 AMI in the same cluster passes
    the platform check and is told no newer agent is available.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateContainerAgent.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    vpc = ec2.create_vpc(
        CidrBlock="10.72.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _TAG}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    offered = None
    for itype in _INSTANCE_TYPE.values():
        zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers both {sorted(_INSTANCE_TYPE.values())!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.72.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    rtb = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": _TAG}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=rtb, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-agentupd-"), Description="sim2real agent egress",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group_once_free(ctx, ec2, sg, subnet),
                             "InvalidGroup.NotFound"))

    role = ctx.unique_name("sim2real-agentupd-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": "agent-update-arm64"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="agent",
                        PolicyDocument=json.dumps(_AGENT_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=role)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=role),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role),
        "NoSuchEntity"))

    cluster = ctx.unique_name("sim2real-agentupd-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_TAG)
    ctx.on_cleanup(_teardown(lambda: _drop_cluster(ecs, cluster), "ClusterNotFoundException"))

    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for arch, param in _AMI_PARAM.items():
        ami = json.loads(ssm.get_parameter(Name=param)["Parameter"]["Value"])["image_id"]
        launch = dict(
            ImageId=ami, InstanceType=_INSTANCE_TYPE[arch], MinCount=1, MaxCount=1,
            UserData=user_data, IamInstanceProfile={"Name": role},
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                                "AssociatePublicIpAddress": True}],
            MetadataOptions={"HttpTokens": "required"},
            TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG},
                               {"ResourceType": "volume", "Tags": _TAG}],
        )
        instance_id = None
        for attempt in range(8):  # a new instance profile is refused until it reaches EC2
            try:
                instance_id = ec2.run_instances(**launch)["Instances"][0]["InstanceId"]
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                    raise
                time.sleep(min(2 ** attempt, 15))
        ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i),
                                 "InvalidInstanceID.NotFound"))

    joined = _until(ctx, lambda: (lambda f: f if set(f) == set(_AMI_PARAM) else None)(
        _registered(ecs, cluster)), "both instances reporting an agent version", _BUDGET_S)

    arm = joined["arm64"]
    x86 = joined["x86_64"]
    got_arm = _outcome(lambda: ecs.update_container_agent(
        cluster=cluster, containerInstance=arm["containerInstanceArn"]))
    got_x86 = _outcome(lambda: ecs.update_container_agent(
        cluster=cluster, containerInstance=x86["containerInstanceArn"]))
    refusal = ("ClientException", "Update not supported on Arm architecture.")
    current = ("NoUpdateAvailableException",
               "There is no update available for your container agent.")
    assert got_x86 == current, (
        f"the x86_64 Amazon Linux 2 instance, already on the recommended agent, answered "
        f"{got_x86!r} instead of {current!r}"
    )
    assert got_arm == refusal, f"the arm64 instance's agent update answered {got_arm!r}"

    after = ecs.describe_container_instances(
        cluster=cluster, containerInstances=[arm["containerInstanceArn"]])["containerInstances"]
    assert len(after) == 1, f"the arm64 container instance read back {len(after)} time(s)"
    assert after[0].get("agentUpdateStatus") == arm.get("agentUpdateStatus"), (
        f"the refused update still moved agentUpdateStatus from "
        f"{arm.get('agentUpdateStatus')!r} to {after[0].get('agentUpdateStatus')!r}"
    )
    before_ver = arm.get("versionInfo", {}).get("agentVersion")
    after_ver = after[0].get("versionInfo", {}).get("agentVersion")
    assert before_ver and after_ver == before_ver, (
        f"the arm64 agent version went from {before_ver!r} to {after_ver!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
