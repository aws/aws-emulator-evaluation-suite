"""security-group-swapped-off-a-primary-interface-becomes-deletable."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-swapped-off-a-primary-interface-becomes-deletable"
GROUP = "state-machine"
SERVICES = ['ec2']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises. An unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_spec(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": name}]}]


def _zone(ec2) -> str:
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones)[0]


def _poll(probe, predicate, *, what: str, budget_s: float = 240.0, interval_s: float = 2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if predicate(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {budget_s}s; last value {value!r}")
        time.sleep(interval_s)


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _terminate(ec2, instance_id: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _poll(lambda: _instance(ec2, instance_id)["State"]["Name"], lambda s: s == "terminated",
              what=f"{instance_id} terminated", budget_s=600)
    return _teardown(undo, "InvalidInstanceID.NotFound")


def _network(ctx, ec2, name: str, cidr: str, **vpc_kwargs) -> tuple[str, str, str]:
    """A VPC with one subnet in the first zone: (vpc_id, subnet_id, zone)."""
    zone = _zone(ec2)
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec("vpc", name),
                            **vpc_kwargs)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id, zone


def _image(ctx) -> str:
    return ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

def _state_tolerant(ec2, instance_id: str) -> str:
    # DescribeInstances can 404 for a moment right after RunInstances returns.
    try:
        return _instance(ec2, instance_id)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "pending"
        raise


def _launch(ctx, ec2, name, subnet_id, **kw):
    instance_id = ec2.run_instances(
        ImageId=_image(ctx), InstanceType=kw.pop("InstanceType", "t3.micro"), MinCount=1, MaxCount=1,
        SubnetId=subnet_id, **kw)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_terminate(ec2, instance_id))
    _poll(lambda: _state_tolerant(ec2, instance_id), lambda s: s == "running",
          what=f"{instance_id} running")
    return instance_id


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """Once ModifyNetworkInterfaceAttribute replaces a running instance's only security group on its
    primary interface, no interface or instance uses the old group and DeleteSecurityGroup removes it.

    Reference: https://docs.aws.amazon.com/cli/latest/reference/ec2/delete-security-group.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgswap-")
    vpc_id, subnet_id, _ = _network(ctx, ec2, name, "10.208.0.0/24")
    groups = {}
    for role in ("old", "new"):
        gid = ec2.create_security_group(GroupName=f"{name}-{role}", Description=f"{role} group", VpcId=vpc_id,
                                        TagSpecifications=_tag_spec("security-group", name))["GroupId"]
        ctx.on_cleanup(_teardown(lambda gid=gid: ec2.delete_security_group(GroupId=gid), "InvalidGroup.NotFound"))
        groups[role] = gid
    instance_id = _launch(ctx, ec2, name, subnet_id, SecurityGroupIds=[groups["old"]],
                          TagSpecifications=_tag_spec("instance", name))
    eni = _instance(ec2, instance_id)["NetworkInterfaces"][0]["NetworkInterfaceId"]
    ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[groups["new"]])
    seen = [g["GroupId"] for g in _instance(ec2, instance_id)["SecurityGroups"]]
    assert seen == [groups["new"]], f"{instance_id} reports groups {seen!r} after the swap to {groups['new']!r}"
    users = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [groups["old"]]}])["NetworkInterfaces"]
    assert users == [], f"interfaces still using {groups['old']!r}: {[u['NetworkInterfaceId'] for u in users]!r}"
    try:
        resp = ec2.delete_security_group(GroupId=groups["old"])
    except ClientError as exc:
        raise AssertionError(f"deleting the unused group {groups['old']!r} answered "
                             f"{(exc.response['Error']['Code'], exc.response['Error'].get('Message'))!r}") from None
    assert resp.get("Return") is True, f"DeleteSecurityGroup returned {resp!r}"
    old_gid = groups["old"]
    code, message = _error(lambda: ec2.describe_security_groups(GroupIds=[old_gid]))
    assert code == "InvalidGroup.NotFound", f"the deleted group still describes ({code!r})"
    assert message == f"The security group '{old_gid}' does not exist", message


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
