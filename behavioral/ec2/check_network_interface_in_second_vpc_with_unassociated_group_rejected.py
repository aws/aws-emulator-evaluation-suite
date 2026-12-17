"""network-interface-in-second-vpc-with-unassociated-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-interface-in-second-vpc-with-unassociated-group-rejected"
GROUP = "security-group-vpc-associations"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _until(read, done, what, budget_s=180.0):
    """Reads ``read()`` until ``done`` holds for it; raises naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _shaped(value, pattern, what):
    """Returns ``value`` once it fullmatches the documented id form ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} id {value!r} does not match {pattern}"
    return value


def _tagged(kind, name, check):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": check}]}]


def _delete_vpc(ec2, vpc_id):
    """Deletes a VPC, waiting out a released interface that still holds it for a moment."""
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _associations(ec2, group_id, vpc_id):
    return ec2.describe_security_group_vpc_associations(
        Filters=[{"Name": "group-id", "Values": [group_id]}, {"Name": "vpc-id", "Values": [vpc_id]}]
    )["SecurityGroupVpcAssociations"]


def _disassociate(ec2, group_id, vpc_id):
    if not _associations(ec2, group_id, vpc_id):
        return
    ec2.disassociate_security_group_vpc(GroupId=group_id, VpcId=vpc_id)
    _until(lambda: _associations(ec2, group_id, vpc_id), lambda a: not a, "the association to go away")


def _delete_interface(ec2, eni_id):
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)

    def gone():
        try:
            ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
                return True
            raise
        return False

    _until(gone, bool, f"network interface {eni_id} to be deleted")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group from one VPC cannot back an interface in a second VPC until it is associated with it,
    and is refused there again with InvalidParameterValue once the association is removed.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgassoc-eni-")
    home = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=_tagged("vpc", name, CHECK))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=home: _delete_vpc(ec2, v))
    _shaped(home, r"vpc-[0-9a-f]+", "the first VPC")
    other = ec2.create_vpc(CidrBlock="10.92.0.0/16", TagSpecifications=_tagged("vpc", name, CHECK))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=other: _delete_vpc(ec2, v))
    _shaped(other, r"vpc-[0-9a-f]+", "the second VPC")
    assert other != home, "the two VPCs came back under one id"
    ec2.get_waiter("vpc_available").wait(VpcIds=[home, other], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available Availability Zone in {ctx.region!r}"
    subnet = ec2.create_subnet(VpcId=other, CidrBlock="10.92.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=_tagged("subnet", name, CHECK))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    _shaped(subnet, r"subnet-[0-9a-f]+", "the subnet")
    group = ec2.create_security_group(VpcId=home, GroupName=name, Description="sim2real shared group",
                                      TagSpecifications=_tagged("security-group", name, CHECK))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    _shaped(group, r"sg-[0-9a-f]+", "the security group")

    def create_interface():
        return ec2.create_network_interface(SubnetId=subnet, Groups=[group],
                                            TagSpecifications=_tagged("network-interface", name, CHECK))

    refused = _refusal(create_interface)
    expected = ("InvalidParameterValue",
                f"Security group {group} and subnet {subnet} belong to different networks.")
    assert refused == expected, f"an unassociated group in another VPC gave {refused!r}, expected {expected!r}"
    held = ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"]
    assert held == [], f"the refused request left interfaces in the subnet: {[i['NetworkInterfaceId'] for i in held]!r}"

    started = ec2.associate_security_group_vpc(GroupId=group, VpcId=other)["State"]
    ctx.on_cleanup(lambda g=group, v=other: _disassociate(ec2, g, v))
    assert started in ("associating", "associated"), f"AssociateSecurityGroupVpc answered State {started!r}"
    _until(lambda: _associations(ec2, group, other),
           lambda a: len(a) == 1 and a[0]["State"] == "associated", "the association to read associated")

    eni = create_interface()["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=eni_id: _delete_interface(ec2, e), "InvalidNetworkInterfaceID.NotFound"))
    _shaped(eni_id, r"eni-[0-9a-f]+", "the network interface")
    read = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert read["VpcId"] == other, f"the interface landed in VPC {read['VpcId']!r}, expected the second VPC"
    assert [g["GroupId"] for g in read["Groups"]] == [group], (
        f"the interface carries groups {read['Groups']!r}, expected only the associated group"
    )

    _delete_interface(ec2, eni_id)
    _disassociate(ec2, group, other)
    again = _refusal(create_interface)
    assert again == expected, f"after disassociation the same request gave {again!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
