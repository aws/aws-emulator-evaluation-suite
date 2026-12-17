"""send-command-windows-only-document-to-linux-node-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-windows-only-document-to-linux-node-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NODE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_TYPE = "t3.micro"
_ONLINE_BUDGET_S = 900
_COMMAND_BUDGET_S = 300
_TAG = [{"Key": "sim2real", "Value": "run-command-platform"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _bounded(ctx, budget_s: float) -> float:
    """The wait budget, capped so the check fails with its own message before the runner stops it."""
    left = ctx.time_left()
    return budget_s if left is None else max(0.0, min(budget_s, left - 120))


def _tag_spec(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": _TAG}]


def _network(ctx, ec2) -> tuple[str, str]:
    """A VPC whose one public subnet reaches the Systems Manager endpoints; no inbound rule anywhere."""
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=_tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})

    igw = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway")
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound"
    ))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
    ))

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_tag_spec("route-table")
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"
    ))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.disassociate_route_table(AssociationId=assoc), "InvalidAssociationID.NotFound"
    ))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-ssm-node-"), Description="sim2real egress only",
        VpcId=vpc, TagSpecifications=_tag_spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"
    ))
    return subnet, group


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role lets a node register with Systems Manager."""
    role = ctx.unique_name("sim2real-behav-ssm-node-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_NODE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_NODE_POLICY), "NoSuchEntity"
    ))
    iam.create_instance_profile(InstanceProfileName=role, Tags=_TAG)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=role), "NoSuchEntity"
    ))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role),
        "NoSuchEntity",
    ))
    return role


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _launch(ctx, ec2, ami: str, subnet: str, group: str, profile: str) -> str:
    """One node; the new instance profile is retried while IAM propagates it to EC2."""
    for attempt in range(10):
        try:
            reservation = ec2.run_instances(
                ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[group],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=_tag_spec("instance") + _tag_spec("volume"),
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        instance_id = reservation["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_teardown(
            lambda iid=instance_id: _terminate(ec2, iid), "InvalidInstanceID.NotFound"
        ))
        return instance_id
    raise AssertionError("the instance profile never became usable by RunInstances")


def _wait_online(ctx, ssm, instance_id: str) -> dict:
    budget_s = _bounded(ctx, _ONLINE_BUDGET_S)
    deadline = time.monotonic() + budget_s
    while True:
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        if found and found[0].get("PingStatus") == "Online":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the node never reported PingStatus Online within {budget_s:.0f}s: {found!r}"
            )
        time.sleep(2)


def _wait_invocation(ctx, ssm, command_id: str, instance_id: str) -> dict:
    budget_s = _bounded(ctx, _COMMAND_BUDGET_S)
    deadline = time.monotonic() + budget_s
    terminal = {"Success", "Failed", "Cancelled", "TimedOut"}
    while True:
        try:
            got = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            got = None
        if got is not None and got["Status"] in terminal:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the invocation never ended within {budget_s:.0f}s: {got!r}")
        time.sleep(2)


def _document(ctx, ssm, steps: list) -> str:
    name = ctx.unique_name("sim2real-behav-ssm-doc-")
    content = {"schemaVersion": "2.2", "description": "sim2real run command document",
               "mainSteps": steps}
    ssm.create_document(Name=name, Content=json.dumps(content), DocumentType="Command",
                        DocumentFormat="JSON", Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    return name


def _commands_for(ssm, document: str) -> list:
    pages = ssm.get_paginator("list_commands").paginate(
        Filters=[{"key": "DocumentName", "value": document}]
    )
    return [c["CommandId"] for page in pages for c in page["Commands"]]


def _listed(ctx, ssm, document: str, expected: list) -> list:
    """The document's command ids, polled until the expected ones are listed."""
    deadline = time.monotonic() + _bounded(ctx, 60)
    while True:
        found = _commands_for(ssm, document)
        if set(expected) <= set(found) or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """Run Command refuses a document whose only plugin runs on Windows when it targets a Linux
    node, with UnsupportedPlatformType and no command recorded, while a Linux document runs there.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-command-ssm-plugin-reference.html
    """
    ssm, ec2, iam = ctx.client("ssm"), ctx.client("ec2"), ctx.client("iam")

    profile = _instance_profile(ctx, iam)
    subnet, group = _network(ctx, ec2)
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance_id = _launch(ctx, ec2, ami, subnet, group, profile)

    linux_doc = _document(ctx, ssm, [{
        "action": "aws:runShellScript", "name": "say",
        "inputs": {"runCommand": ["echo platform-check-ran"]},
    }])
    windows_doc = _document(ctx, ssm, [{
        "action": "aws:psModule", "name": "module",
        "inputs": {"source": "C:\\sim2real\\absent-module.zip"},
    }])
    platforms = ssm.describe_document(Name=windows_doc)["Document"].get("PlatformTypes")
    assert platforms == ["Windows"], f"a psModule-only document lists platforms {platforms!r}"
    linux_platforms = ssm.describe_document(Name=linux_doc)["Document"].get("PlatformTypes", [])
    assert "Linux" in linux_platforms, f"a runShellScript document lists {linux_platforms!r}"

    node = _wait_online(ctx, ssm, instance_id)
    assert node.get("PlatformType") == "Linux", f"the node reports platform {node.get('PlatformType')!r}"

    sent = ssm.send_command(DocumentName=linux_doc, InstanceIds=[instance_id])["Command"]
    done = _wait_invocation(ctx, ssm, sent["CommandId"], instance_id)
    assert (done["Status"], done["StandardOutputContent"].strip()) == ("Success", "platform-check-ran"), (
        f"the Linux document ended {done['Status']!r} with output {done['StandardOutputContent']!r}"
    )

    refused = _refusal(lambda: ssm.send_command(DocumentName=windows_doc, InstanceIds=[instance_id]))
    assert refused == (
        "UnsupportedPlatformType",
        "Cannot perform operation for instance id with unsupported platform type.",
    ), f"sending a Windows-only document to a Linux node gave {refused!r}"

    ran = _listed(ctx, ssm, linux_doc, [sent["CommandId"]])
    assert ran == [sent["CommandId"]], f"the Linux document lists commands {ran!r}, expected only its own"
    recorded = _commands_for(ssm, windows_doc)
    assert recorded == [], f"the refused send still recorded commands {recorded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
