"""network-acl-association-with-acl-of-another-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-acl-association-with-acl-of-another-vpc-rejected"
GROUP = "network-acl"
SERVICES = ["ec2"]


def _shaped(value, prefix):
    """``value`` when it is an EC2 id of the form ``<prefix>-<hex>``; any other value fails."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[0-9a-f]{8,17}", value), (
        f"a {prefix} id has shape {str(value)[:len(prefix) + 1]!r} of length {len(str(value))}"
    )
    return value


def _create_vpc(ec2, cidr, label):
    """CreateVpc, waiting with backoff while the Region's VPC allowance is held by other work."""
    for attempt in range(8):
        try:
            return ec2.create_vpc(
                CidrBlock=cidr,
                TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": label}]}],
            )["Vpc"]["VpcId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "VpcLimitExceeded" or attempt == 7:
                raise
        time.sleep(min(30, 2 ** (attempt + 1)))
    raise AssertionError("unreachable: CreateVpc retries exhausted")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """``(code, message)`` of the refused call; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the association was accepted: {result.get('NewAssociationId', '')[:9]!r}")


def _holder(ec2, subnet_id, want=None, budget_s=60.0):
    """The ACL associated with ``subnet_id``, polled until it is ``want`` when one is named."""
    deadline = time.monotonic() + budget_s
    while True:
        acls = ec2.describe_network_acls(
            Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}]
        )["NetworkAcls"]
        if len(acls) == 1 and (want is None or acls[0]["NetworkAclId"] == want):
            return acls[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the subnet is held by {len(acls)} ACLs, not the expected one")
        time.sleep(2)


def _vpc(ec2, ctx, cidr, label):
    vpc_id = _create_vpc(ec2, cidr, label)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    return _shaped(vpc_id, "vpc")


def _acl(ec2, ctx, vpc_id, label):
    acl_id = ec2.create_network_acl(
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "network-acl", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id), "InvalidNetworkAclID.NotFound")
    )
    return _shaped(acl_id, "acl")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ReplaceNetworkAclAssociation refuses to move a subnet onto an ACL of another VPC, and the
    subnet stays on its default ACL until an ACL of its own VPC takes the association.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/network-acls.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nacl-xvpc-")
    home_vpc = _vpc(ec2, ctx, "10.73.0.0/16", label)
    other_vpc = _vpc(ec2, ctx, "10.74.0.0/16", label)
    home_acl = _acl(ec2, ctx, home_vpc, label)
    foreign_acl = _acl(ec2, ctx, other_vpc, label)

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region lists no available Availability Zone"
    # Created after the ACLs so that it is deleted first, which releases its association.
    subnet_id = ec2.create_subnet(
        VpcId=home_vpc,
        CidrBlock="10.73.3.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

    default_acl = _holder(ec2, subnet_id)
    assert default_acl["IsDefault"] is True, "a new subnet is not held by its VPC's default ACL"
    _shaped(default_acl["NetworkAclId"], "acl")
    assoc_id = _shaped(
        next(a["NetworkAclAssociationId"] for a in default_acl["Associations"] if a["SubnetId"] == subnet_id),
        "aclassoc",
    )

    code, message = _error(
        lambda: ec2.replace_network_acl_association(AssociationId=assoc_id, NetworkAclId=foreign_acl)
    )
    assert (code, message) == (
        "InvalidParameterValue",
        f"network ACL {foreign_acl} and subnet {subnet_id} belong to different networks",
    ), (
        f"associating an ACL of another VPC answered {code!r} {message!r}"
    )

    still = _holder(ec2, subnet_id, want=default_acl["NetworkAclId"])
    assert still["IsDefault"] is True, "after the refusal the subnet is no longer on the default ACL"
    foreign = ec2.describe_network_acls(NetworkAclIds=[foreign_acl])["NetworkAcls"][0]
    assert foreign["Associations"] == [], (
        f"the refused ACL now lists {len(foreign['Associations'])} associations"
    )

    new_assoc = ec2.replace_network_acl_association(AssociationId=assoc_id, NetworkAclId=home_acl)[
        "NewAssociationId"
    ]
    _shaped(new_assoc, "aclassoc")
    moved = _holder(ec2, subnet_id, want=home_acl)
    assert [a["SubnetId"] for a in moved["Associations"]] == [subnet_id], (
        "the ACL of the subnet's own VPC does not list the subnet after the replace"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
