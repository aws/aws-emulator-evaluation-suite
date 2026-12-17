"""network-acl-tag-specification-for-another-resource-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-acl-tag-specification-for-another-resource-type-rejected"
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


def _custom_acls(ec2, vpc_id):
    pages = ec2.get_paginator("describe_network_acls").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "default", "Values": ["false"]}]
    )
    return [acl for page in pages for acl in page["NetworkAcls"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateNetworkAcl refuses a TagSpecification whose ResourceType names another resource, and
    creates no ACL; the same tags under ResourceType network-acl create a tagged ACL.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TagSpecification.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nacl-tagspec-")
    vpc_id = _create_vpc(ec2, "10.83.0.0/16", label)
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    acl_tags = [{"Key": "sim2real", "Value": label}]

    try:
        stray = ec2.create_network_acl(
            VpcId=vpc_id, TagSpecifications=[{"ResourceType": "subnet", "Tags": acl_tags}]
        )["NetworkAcl"]["NetworkAclId"]
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(
            _teardown(lambda: ec2.delete_network_acl(NetworkAclId=stray), "InvalidNetworkAclID.NotFound")
        )
        raise AssertionError("a subnet TagSpecification on CreateNetworkAcl was accepted and made an ACL")
    assert (code, message) == (
        "InvalidParameterValue",
        "'subnet' is not a valid taggable resource type for this operation.",
    ), (
        f"a subnet TagSpecification on CreateNetworkAcl answered {code!r} {message!r}"
    )
    stray_acls = _custom_acls(ec2, vpc_id)
    assert stray_acls == [], f"the refused request left {len(stray_acls)} custom ACLs in the VPC"

    acl = ec2.create_network_acl(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "network-acl", "Tags": acl_tags}]
    )["NetworkAcl"]
    acl_id = acl["NetworkAclId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_network_acl(NetworkAclId=acl_id), "InvalidNetworkAclID.NotFound")
    )
    _shaped(acl_id, "acl")
    got = {t["Key"]: t["Value"] for t in acl["Tags"]}
    assert got == {"sim2real": label}, f"the control ACL answered tags {got!r}"
    deadline = time.monotonic() + 60
    while True:
        tagged = ec2.describe_tags(
            Filters=[{"Name": "resource-id", "Values": [acl_id]}, {"Name": "key", "Values": ["sim2real"]}]
        )["Tags"]
        read = [(t["ResourceType"], t["Value"] == label) for t in tagged]
        if read == [("network-acl", True)]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60 s DescribeTags still lists {read!r} as (type, matches) for the control ACL's"
                " sim2real tag; expected [('network-acl', True)]"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
