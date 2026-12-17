"""eni-ipv6-prefix-outside-subnet-or-without-ipv6-block-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eni-ipv6-prefix-outside-subnet-or-without-ipv6-block-rejected"
GROUP = "ipv6-prefix-delegation"
SERVICES = ["ec2"]

_ENI_ID = re.compile(r"^eni-[0-9a-f]{8,17}$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{8,17}$")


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


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return max(30.0, min(cap, (left if left is not None else cap) - 60.0))


def _poll(fn, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _vpc_ipv6_block(ec2, vpc_id: str):
    vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
        if assoc["Ipv6CidrBlockState"]["State"] == "associated":
            return assoc["Ipv6CidrBlock"]
    return None


def _refused(ctx, ec2, **kwargs):
    """(code, message) of a CreateNetworkInterface expected to fail; a success is deleted, then raises."""
    try:
        made = ec2.create_network_interface(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    eni = made["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=eni: ec2.delete_network_interface(NetworkInterfaceId=e),
                             "InvalidNetworkInterfaceID.NotFound"))
    raise AssertionError(f"CreateNetworkInterface {sorted(kwargs)!r} was accepted: {made!r}")


def _enis_in(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    return sorted(e["NetworkInterfaceId"] for page in pages for e in page["NetworkInterfaces"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit IPv6 prefix outside the subnet's /64, and an IPv6 prefix count in a subnet with
    no IPv6 block, are refused and create no interface; a counted prefix in the dual-stack subnet works.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-prefix-eni.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-v6rej-")

    vpc_id = ec2.create_vpc(CidrBlock="10.41.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"

    vpc_block = ipaddress.IPv6Network(_poll(lambda: _vpc_ipv6_block(ec2, vpc_id),
                                            _wait_s(ctx, 180), "the VPC's IPv6 /56"))
    blocks = vpc_block.subnets(new_prefix=64)
    dual_block, unused_block = next(blocks), next(blocks)

    dual_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.41.0.0/24",
                                Ipv6CidrBlock=str(dual_block),
                                TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=dual_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(dual_id), f"CreateSubnet returned SubnetId {dual_id!r}"

    v4_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.41.1.0/24",
                              TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=v4_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.match(v4_id), f"CreateSubnet returned SubnetId {v4_id!r}"

    # A /80 inside the VPC's /56 but in a /64 no subnet holds.
    outside = ipaddress.IPv6Network((int(unused_block.network_address) | 0x0C0D << 48, 80))
    outside_answer = _refused(ctx, ec2, SubnetId=dual_id,
                              Ipv6Prefixes=[{"Ipv6Prefix": str(outside)}],
                              TagSpecifications=_tags("network-interface", name))
    v4_answer = _refused(ctx, ec2, SubnetId=v4_id, Ipv6PrefixCount=1,
                         TagSpecifications=_tags("network-interface", name))
    outside_code, outside_msg = outside_answer
    assert outside_code == "InvalidParameterValue", (
        f"a prefix outside the subnet answered {outside_answer!r}; v4 {v4_answer!r}"
    )
    assert outside_msg.startswith("The prefix ") and outside_msg.endswith(
        " is outside of the subnet's cidrBlock."), (
        f"the outside-prefix refusal has another template: {outside_msg!r}"
    )
    assert str(outside) in outside_msg, (
        f"the outside-prefix refusal does not name the prefix {outside}: {outside_msg!r}"
    )
    v4_code, v4_msg = v4_answer
    assert v4_code == "InvalidParameterValue", (
        f"Ipv6PrefixCount in an IPv4-only subnet answered {v4_answer!r}"
    )
    assert v4_msg == "Subnet does not contain any IPv6 CIDR block ranges", (
        f"Ipv6PrefixCount in an IPv4-only subnet answered message {v4_msg!r}"
    )

    assert _enis_in(ec2, dual_id) == [], f"refused create left interfaces {_enis_in(ec2, dual_id)!r}"
    assert _enis_in(ec2, v4_id) == [], f"refused create left interfaces {_enis_in(ec2, v4_id)!r}"

    control = ec2.create_network_interface(
        SubnetId=dual_id, Ipv6PrefixCount=1,
        TagSpecifications=_tags("network-interface", name))["NetworkInterface"]
    control_id = control["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=control_id: ec2.delete_network_interface(
        NetworkInterfaceId=e), "InvalidNetworkInterfaceID.NotFound"))
    assert _ENI_ID.match(control_id), f"CreateNetworkInterface returned id {control_id!r}"
    got = [ipaddress.IPv6Network(p["Ipv6Prefix"]) for p in control.get("Ipv6Prefixes", [])]
    assert len(got) == 1 and got[0].prefixlen == 80 and got[0].subnet_of(dual_block), (
        f"the counted control in the dual-stack subnet {dual_block} received {got!r}"
    )
    assert _enis_in(ec2, dual_id) == [control_id], (
        f"the dual-stack subnet holds {_enis_in(ec2, dual_id)!r}, expected only the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
