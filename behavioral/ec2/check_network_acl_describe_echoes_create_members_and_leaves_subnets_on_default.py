"""network-acl-describe-echoes-create-members-and-leaves-subnets-on-default."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-acl-describe-echoes-create-members-and-leaves-subnets-on-default"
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


def _until(read, ready, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ready(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _acls(ec2, filters):
    pages = ec2.get_paginator("describe_network_acls").paginate(Filters=filters)
    return [acl for page in pages for acl in page["NetworkAcls"]]


def _entry_set(entries):
    return {
        (e["RuleNumber"], e["Egress"], e["RuleAction"], e["Protocol"], e.get("CidrBlock"))
        for e in entries
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new custom network ACL reads back with the VPC and tags it was created with, one deny-all
    entry per direction and no association, while the VPC's subnet stays on the default ACL.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/create-network-acl.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nacl-echo-")

    vpc_id = _create_vpc(ec2, "10.42.0.0/16", label)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region lists no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.42.7.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

    sent_tags = {"sim2real": label, "Name": f"{label}-edge", "cost center": "net/ops:42"}
    created = ec2.create_network_acl(
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "network-acl", "Tags": [{"Key": k, "Value": v} for k, v in sent_tags.items()]}
        ],
    )["NetworkAcl"]
    acl_id = created["NetworkAclId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id), "InvalidNetworkAclID.NotFound")
    )
    _shaped(acl_id, "acl")

    want_entries = {(32767, True, "deny", "-1", "0.0.0.0/0"), (32767, False, "deny", "-1", "0.0.0.0/0")}
    got_tags = {t["Key"]: t["Value"] for t in created["Tags"]}
    assert created["VpcId"] == vpc_id, "CreateNetworkAcl answered a different VpcId than it was given"
    assert created["IsDefault"] is False, f"a created ACL answered IsDefault={created['IsDefault']!r}"
    assert got_tags == sent_tags, f"CreateNetworkAcl answered tags {got_tags!r}, sent {sent_tags!r}"
    assert created["Associations"] == [], f"a new ACL answered associations {created['Associations']!r}"
    assert _entry_set(created["Entries"]) == want_entries, (
        f"CreateNetworkAcl answered entries {sorted(_entry_set(created['Entries']))!r}"
    )

    by_tag = _until(
        lambda: _acls(ec2, [{"Name": "tag:sim2real", "Values": [label]}]),
        lambda acls: len(acls) == 1,
        "the created ACL under its tag filter",
    )
    read = by_tag[0]
    read_tags = {t["Key"]: t["Value"] for t in read["Tags"]}
    assert read["NetworkAclId"] == acl_id, "the tag filter found an ACL other than the one created"
    assert read["VpcId"] == vpc_id, "DescribeNetworkAcls reports a different VpcId than the create set"
    assert read["OwnerId"] == ctx.account, "DescribeNetworkAcls reports an OwnerId other than the caller"
    assert read["IsDefault"] is False, f"DescribeNetworkAcls reports IsDefault={read['IsDefault']!r}"
    assert read_tags == sent_tags, f"DescribeNetworkAcls reports tags {read_tags!r}, created with {sent_tags!r}"
    assert read["Associations"] == [], f"a new ACL reads back associations {read['Associations']!r}"
    assert _entry_set(read["Entries"]) == want_entries, (
        f"DescribeNetworkAcls reports entries {sorted(_entry_set(read['Entries']))!r}"
    )

    custom = _acls(ec2, [{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "default", "Values": ["false"]}])
    assert [a["NetworkAclId"] for a in custom] == [acl_id], (
        f"the VPC holds {len(custom)} non-default ACLs, expected only the created one"
    )

    holding = _until(
        lambda: _acls(ec2, [{"Name": "association.subnet-id", "Values": [subnet_id]}]),
        lambda acls: len(acls) == 1,
        "the ACL associated with the subnet",
    )[0]
    assert holding["NetworkAclId"] != acl_id, "creating an ACL associated it with the VPC's existing subnet"
    assert holding["IsDefault"] is True, f"the subnet's ACL reports IsDefault={holding['IsDefault']!r}"
    assert holding["VpcId"] == vpc_id, "the subnet's ACL belongs to another VPC"
    subnets = [a["SubnetId"] for a in holding["Associations"]]
    assert subnets == [subnet_id], f"the default ACL lists {len(subnets)} associations, expected the one subnet"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
