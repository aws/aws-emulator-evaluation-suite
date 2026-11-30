"""command-to-an-unmatched-tag-completes-success-with-no-instances-in-tag."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-to-an-unmatched-tag-completes-success-with-no-instances-in-tag"
GROUP = "state-machine"
SERVICES = ["ssm"]

_FINAL = ("Success", "Failed", "Cancelled", "TimedOut")
_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _gone(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes are swallowed."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _once_released(ctx, undo, *not_found: str):
    """A network delete retried with backoff, within the teardown's time left, while a
    terminated node's interface still holds it."""

    def _run() -> None:
        delay = 1.0
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                left = ctx.time_left()
                if code != "DependencyViolation" or (left is not None and left < delay + 5):
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 2.0)

    return _run


def _wait_for(ctx, read, done, what: str, cap_s: float, every_s: float = 2.0, reserve_s=120):
    """Poll ``read()`` until ``done(value)``, within ``cap_s`` and the time left less
    ``reserve_s``, never under half the time left."""
    left = ctx.time_left()
    budget_s = cap_s if left is None else min(cap_s, max(left - reserve_s, left / 2))
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(every_s)
        value = read()
    return value


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _named(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}]}]


def _network(ctx, ec2) -> str:
    """A public subnet in a VPC the check owns, in a zone that offers t3.micro."""
    offered = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    zone = sorted(o["Location"] for o in offered)[0]
    name = ctx.unique_name("sim2real-runcmd-net-")

    vpc_id = ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=_named("vpc", name))[
        "Vpc"
    ]["VpcId"]
    ctx.on_cleanup(_once_released(ctx, lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _wait_for(
        ctx,
        lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"],
        lambda s: s == "available",
        "the VPC becoming available",
        60,
        2,
    )

    igw_id = ec2.create_internet_gateway(TagSpecifications=_named("internet-gateway", name))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _once_released(
            ctx,
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        _once_released(
            ctx,
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.42.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=_named("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _once_released(ctx, lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})

    table_id = ec2.create_route_table(VpcId=vpc_id, TagSpecifications=_named("route-table", name))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _once_released(
            ctx,
            lambda: ec2.delete_route_table(RouteTableId=table_id),
            "InvalidRouteTableID.NotFound",
        )
    )
    ec2.create_route(RouteTableId=table_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    assoc_id = ec2.associate_route_table(RouteTableId=table_id, SubnetId=subnet_id)[
        "AssociationId"
    ]
    ctx.on_cleanup(
        _gone(
            lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
            "InvalidAssociationID.NotFound",
        )
    )
    return subnet_id


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role lets the node's agent register with Systems Manager."""
    role = ctx.unique_name("sim2real-runcmd-node-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust))
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(
        _gone(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY), "NoSuchEntity")
    )
    iam.create_instance_profile(InstanceProfileName=role)
    ctx.on_cleanup(
        _gone(lambda: iam.delete_instance_profile(InstanceProfileName=role), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(
        _gone(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role),
            "NoSuchEntity",
        )
    )
    return role


def _launch(ctx, ec2, subnet_id: str, profile: str, tag_key: str, tag_value: str) -> str:
    """One t3.micro node carrying ``tag_key=tag_value``, terminated and gone before its network."""
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    attempts = 0
    while True:
        attempts += 1
        try:
            reservation = ec2.run_instances(
                ImageId=image,
                InstanceType="t3.micro",
                MinCount=1,
                MaxCount=1,
                SubnetId=subnet_id,
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": [{"Key": tag_key, "Value": tag_value}]}
                ],
            )
            break
        except ClientError as exc:
            # RunInstances refuses a new instance profile until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempts >= 30:
                raise
            time.sleep(2)
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))
    return instance_id


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the node and wait, within the time left, until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(
        ctx,
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][
            0
        ]["State"]["Name"],
        lambda state: state == "terminated",
        "the node reaching terminated",
        300,
        2,
        reserve_s=5,
    )


def _settle(ctx, ssm, command_id: str) -> dict:
    """The command as ListCommands reports it once its Status is terminal."""

    def _read() -> dict:
        found = ssm.list_commands(CommandId=command_id)["Commands"]
        assert [c["CommandId"] for c in found] == [command_id], (
            f"ListCommands by id returned {len(found)} command(s), not exactly the one sent"
        )
        return found[0]

    return _wait_for(
        ctx, _read, lambda c: c["Status"] in _FINAL, "the command reaching a terminal status", 300
    )


def _invocations(ssm, command_id: str) -> list:
    return [
        inv
        for page in ssm.get_paginator("list_command_invocations").paginate(CommandId=command_id)
        for inv in page["CommandInvocations"]
    ]


def _send(ssm, tag_key: str, tag_value: str) -> str:
    sent = ssm.send_command(
        DocumentName="AWS-RunShellScript",
        Targets=[{"Key": f"tag:{tag_key}", "Values": [tag_value]}],
        Parameters={"commands": ["true"]},
    )["Command"]
    command_id = sent["CommandId"]
    assert _COMMAND_ID.fullmatch(command_id), (
        f"SendCommand returned a CommandId of length {len(command_id)} that is not a UUID"
    )
    return command_id


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A Run Command sent to a tag value no managed node carries settles Success with the detail
    NoInstancesInTag, zero targets and no invocations, while the same key with the value a live
    node carries runs on that node.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    tag_key = ctx.unique_name("sim2real-runcmd-key-")
    carried = ctx.unique_name("carried-")
    unmatched = ctx.unique_name("unmatched-")

    subnet_id = _network(ctx, ec2)
    profile = _instance_profile(ctx, iam)
    instance_id = _launch(ctx, ec2, subnet_id, profile, tag_key, carried)

    _wait_for(
        ctx,
        lambda: [
            i.get("PingStatus")
            for i in ssm.describe_instance_information(
                Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
            )["InstanceInformationList"]
        ],
        lambda pings: pings == ["Online"],
        "the launched node registering Online as a managed node",
        600,
    )

    control_id = _send(ssm, tag_key, carried)
    control = _settle(ctx, ssm, control_id)
    assert (control["Status"], control["TargetCount"], control["CompletedCount"]) == (
        "Success",
        1,
        1,
    ), (
        "a command to the tag value the node carries ended "
        f"{control['Status']!r} with TargetCount {control['TargetCount']} and "
        f"CompletedCount {control['CompletedCount']}, expected Success, 1 and 1"
    )
    ran = _invocations(ssm, control_id)
    assert [(i["InstanceId"], i["Status"]) for i in ran] == [(instance_id, "Success")], (
        f"the matched command lists {len(ran)} invocation(s) with statuses "
        f"{[i['Status'] for i in ran]}, expected one Success on the launched node"
    )
    on_node = ssm.get_command_invocation(CommandId=control_id, InstanceId=instance_id)
    assert on_node["Status"] == "Success", (
        f"GetCommandInvocation for the matched command on the node read {on_node['Status']!r}"
    )

    command_id = _send(ssm, tag_key, unmatched)
    command = _settle(ctx, ssm, command_id)
    assert command["Status"] == "Success", (
        f"a command matching no node ended {command['Status']!r}, expected 'Success'"
    )
    assert command["StatusDetails"] == "NoInstancesInTag", (
        f"StatusDetails was {command['StatusDetails']!r}, expected 'NoInstancesInTag'"
    )
    counts = {k: command[k] for k in ("TargetCount", "CompletedCount", "ErrorCount")}
    assert counts == {"TargetCount": 0, "CompletedCount": 0, "ErrorCount": 0}, (
        f"a command matching no node reports counts {counts!r}, expected all zero"
    )
    assert command["Targets"] == [{"Key": f"tag:{tag_key}", "Values": [unmatched]}], (
        f"the settled command lists targets {command['Targets']!r}"
    )

    invocations = _invocations(ssm, command_id)
    assert invocations == [], (
        f"a command matching no node has {len(invocations)} invocation(s), expected none"
    )
    code, message = _refusal(
        lambda: ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    )
    # The message names the command and node; grade its wording with each replaced.
    wording = message.replace(command_id, "<command>").replace(instance_id, "<node>")
    refused = (code, wording)
    expected = ("InvocationDoesNotExist", "Invocation not found for <command>, <node>")
    assert refused == expected, (
        f"GetCommandInvocation for the unmatched command on the node answered {refused!r} "
        f"once its ids are replaced, expected {expected!r}"
    )

    _terminate(ctx, ec2, instance_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
