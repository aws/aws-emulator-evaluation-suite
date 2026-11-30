"""put-inventory-context-key-over-64-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-inventory-context-key-over-64-characters-rejected"
GROUP = "validation"
SERVICES = ["ssm"]

# Launching a node and waiting for its agent to report Online takes minutes.
_BUDGET_S = 900
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_CAPTURE_TIME = "2026-01-15T08:30:00Z"


def _time_left(ctx) -> float:
    """Seconds left in the run; _BUDGET_S outside a runner's budget."""
    left = ctx.time_left()
    return float(_BUDGET_S) if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(undo, *not_found: str, attempts: int = 8):
    """Delete once its dependants are gone: a DependencyViolation backs off and retries, bounded."""

    def run_undo() -> None:
        for attempt in range(attempts):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == attempts - 1:
                    raise
            time.sleep(min(2.0 * 2**attempt, 30.0))

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` the call is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _node_role(ctx, iam, name: str) -> str:
    """An instance profile whose role lets the node's agent register with Systems Manager."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn), "NoSuchEntity")
    )
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )
    return name


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [
        {
            "ResourceType": kind,
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
        }
    ]


def _public_subnet(ctx, ec2, name: str) -> tuple[str, str]:
    """A VPC with one subnet whose only route out is an internet gateway, and a no-ingress group."""
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    igw = ec2.create_internet_gateway(TagSpecifications=_tag_spec("internet-gateway", name))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(
        _retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"

    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.61.1.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})

    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tag_spec("route-table", name))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=link),
            "InvalidAssociationID.NotFound",
        )
    )

    group = ec2.create_security_group(
        GroupName=name,
        Description="managed node with no inbound rules",
        VpcId=vpc,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(
        _retry_dependency(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")
    )
    return subnet, group


def _terminate(ec2, instance_id: str, timeout_s: float = 420.0) -> None:
    """Terminate the node and wait until it is gone, so its role and network can be deleted."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the node was still {state!r} after {timeout_s} s of termination")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _launch_node(ctx, ec2, ssm, profile: str, subnet: str, group: str, name: str) -> str:
    """A running instance; a profile IAM has not yet propagated to EC2 is retried, bounded."""
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    for attempt in range(10):
        try:
            reply = ec2.run_instances(
                ImageId=ami,
                InstanceType=_INSTANCE_TYPE,
                MinCount=1,
                MaxCount=1,
                SubnetId=subnet,
                SecurityGroupIds=[group],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=_tag_spec("instance", name) + _tag_spec("volume", name),
            )
            break
        except ClientError as exc:
            pending_profile = (
                exc.response["Error"]["Code"] == "InvalidParameterValue"
                and "iam instance profile" in exc.response["Error"].get("Message", "").lower()
            )
            if not pending_profile or attempt == 9 or _time_left(ctx) < 300:
                raise
        time.sleep(min(2.0 * 2**attempt, 20.0))
    instance_id = reply["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda iid=instance_id: _terminate(ec2, iid), "InvalidInstanceID.NotFound")
    )
    return instance_id


def _wait_online(ctx, ssm, instance_id: str) -> None:
    """Poll until the node's agent reports Online, leaving time for the assertions and teardown."""
    deadline = time.monotonic() + max(60.0, _time_left(ctx) - 240.0)
    delay = 2.0
    while True:
        nodes = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        if nodes and nodes[0].get("PingStatus") == "Online":
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the managed node never reported PingStatus Online; last read {nodes!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _delete_type(ssm, type_name: str, attempts: int = 8) -> None:
    """Delete a custom type that was written; a type not yet readable is retried, never taken as gone."""
    for attempt in range(attempts):
        try:
            ssm.delete_inventory(TypeName=type_name, SchemaDeleteOption="DeleteSchema")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTypeNameException" or attempt == attempts - 1:
                raise
        time.sleep(min(2.0 * 2**attempt, 30.0))


def _item(type_name: str, context: dict, stage: str) -> dict:
    return {
        "TypeName": type_name,
        "SchemaVersion": "1.0",
        "CaptureTime": _CAPTURE_TIME,
        "Context": context,
        "Content": [{"Stage": stage}],
    }


def _entries(ctx, ssm, instance_id: str, type_name: str, want: list) -> list:
    """The stored entries of ``type_name``, polled until they equal ``want`` or time runs short."""
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 200.0))
    while True:
        try:
            got = ssm.list_inventory_entries(InstanceId=instance_id, TypeName=type_name)["Entries"]
        except ClientError as exc:
            # A type first written moments ago may not be readable yet.
            if exc.response["Error"]["Code"] != "InvalidTypeNameException":
                raise
            got = exc.response["Error"]["Code"]
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
    "dp:api",
    "plane:data",
    "resource:account-singleton:ssm-custom-inventory-schemas",
)
def run(ctx) -> None:
    """PutInventory checks the 64-character Context key bound before a custom type's refusal of any
    Context: 64 characters meet the type's refusal, 65 the length bound; each leaves entries as stored.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-invctx-")

    profile = _node_role(ctx, iam, name)
    subnet, group = _public_subnet(ctx, ec2, name)
    instance_id = _launch_node(ctx, ec2, ssm, profile, subnet, group, name)
    _wait_online(ctx, ssm, instance_id)

    type_name = f"Custom:{name.replace('-', '')}"

    plain = {
        "TypeName": type_name,
        "SchemaVersion": "1.0",
        "CaptureTime": _CAPTURE_TIME,
        "Content": [{"Stage": "stored"}],
    }
    ssm.put_inventory(InstanceId=instance_id, Items=[plain])
    ctx.on_cleanup(lambda: _delete_type(ssm, type_name))
    stored = _entries(ctx, ssm, instance_id, type_name, [{"Stage": "stored"}])
    assert stored == [{"Stage": "stored"}], (
        f"the item without a Context was not stored as sent; entries {stored!r}"
    )

    at_limit = "k" * 64
    code, message = _refusal(
        lambda: ssm.put_inventory(
            InstanceId=instance_id, Items=[_item(type_name, {at_limit: "edge"}, "at-limit")]
        )
    )
    # A key of exactly 64 characters clears the length bound and meets the type's own rule.
    assert (
        code == "UnsupportedInventoryItemContextException"
        and message.startswith("Inventory item context is not supported for inventory type (")
        and message.endswith(").")
        and type_name in message
    ), f"a 64-character Context key on a custom type was answered {code!r}: {message!r}"
    kept = _entries(ctx, ssm, instance_id, type_name, [{"Stage": "stored"}])
    assert kept == [{"Stage": "stored"}], (
        f"the refused 64-character item changed the stored entries to {kept!r}"
    )

    over_limit = "k" * 65
    code, message = _refusal(
        lambda: ssm.put_inventory(
            InstanceId=instance_id, Items=[_item(type_name, {over_limit: "edge"}, "over-limit")]
        )
    )
    # The message echoes the refused map between its prefix and the constraint it failed.
    assert (
        code == "ValidationException"
        and message.startswith("1 validation error detected: Value '")
        and message.endswith(
            "' at 'items.1.member.context' failed to satisfy constraint: Map keys must satisfy "
            "constraint: [Member must have length less than or equal to 64, Member must have "
            "length greater than or equal to 1, Member must satisfy regular expression pattern: "
            "^([\\s\\S]*)$]"
        )
    ), f"a 65-character Context key was answered {code!r}: {message!r}"
    after = _entries(ctx, ssm, instance_id, type_name, [{"Stage": "stored"}])
    assert after == [{"Stage": "stored"}], (
        f"the refused 65-character item changed the stored entries to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
