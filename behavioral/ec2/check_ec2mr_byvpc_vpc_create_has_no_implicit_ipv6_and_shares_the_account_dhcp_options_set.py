"""ec2mr-byvpc-vpc-create-has-no-implicit-ipv6-and-shares-the-account-dhcp-options-set."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-vpc-create-has-no-implicit-ipv6-and-shares-the-account-dhcp-options-set"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC created without an IPv6 request carries no IPv6 CIDR association, and two VPCs
    created back-to-back inherit the SAME account DHCP options set rather than one minted per VPC.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/vpc-dhcp-options-sets.html
    """

    ec2 = ctx.client("ec2")

    def _mk(cidr: str, tag: str) -> dict:
        made = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
            {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag},
                                             {"Key": "sim2real", "Value": "ec2-multiregion"}]}])["Vpc"]
        ctx.on_cleanup(lambda: _delete_net(ec2, "vpc", made["VpcId"]))
        return made

    made_a = _mk("10.64.0.0/16", ctx.unique_name("sim2real-ec2mr-byvpc-a-"))
    made_b = _mk("10.65.0.0/16", ctx.unique_name("sim2real-ec2mr-byvpc-b-"))
    vpc_a, vpc_b = made_a["VpcId"], made_b["VpcId"]

    assert made_a["Ipv6CidrBlockAssociationSet"] == [], (
        f"no IPv6 CIDR was requested for {vpc_a}, so CreateVpc's own response carries an empty "
        f"association set; got {made_a['Ipv6CidrBlockAssociationSet']!r}"
    )
    assert made_a["DhcpOptionsId"].startswith("dopt-"), (
        f"a VPC is created with a DHCP options set already attached; {vpc_a} reports "
        f"{made_a['DhcpOptionsId']!r}"
    )
    assert made_b["DhcpOptionsId"] == made_a["DhcpOptionsId"], (
        f"two VPCs created back-to-back with no DhcpOptionsId specified should inherit the same "
        f"account set rather than one minted per VPC; {vpc_a} got {made_a['DhcpOptionsId']!r}, "
        f"{vpc_b} got {made_b['DhcpOptionsId']!r}"
    )

    read_a = _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc_a])["Vpcs"][0],
                        lambda v: v["State"] == "available", timeout_s=120.0,
                        description=f"{vpc_a} reaches state available")
    read_b = _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc_b])["Vpcs"][0],
                        lambda v: v["State"] == "available", timeout_s=120.0,
                        description=f"{vpc_b} reaches state available")

    assert "Ipv6CidrBlockAssociationSet" not in read_a, (
        f"DescribeVpcs must agree with CreateVpc that {vpc_a} carries no IPv6 association — "
        f"DescribeVpcs OMITS the key entirely for a VPC with no IPv6 block, unlike CreateVpc's own "
        f"empty-list response; got {read_a.get('Ipv6CidrBlockAssociationSet')!r} among keys "
        f"{sorted(read_a)!r}"
    )
    assert read_a["DhcpOptionsId"] == made_a["DhcpOptionsId"], (
        f"DescribeVpcs must agree with CreateVpc on {vpc_a}'s DhcpOptionsId; CreateVpc reported "
        f"{made_a['DhcpOptionsId']!r}, DescribeVpcs reports {read_a['DhcpOptionsId']!r}"
    )
    assert read_b["DhcpOptionsId"] == made_a["DhcpOptionsId"], (
        f"DescribeVpcs must agree that {vpc_b} shares {vpc_a}'s DhcpOptionsId; DescribeVpcs "
        f"reports {read_b['DhcpOptionsId']!r} for {vpc_b} against {made_a['DhcpOptionsId']!r}"
    )

    # A terminal read through a THIRD operation: the shared id must resolve to a real DHCP
    # options set, not merely a string both VPCs happen to echo back.
    opts = ec2.describe_dhcp_options(DhcpOptionsIds=[made_a["DhcpOptionsId"]])["DhcpOptions"]
    assert len(opts) == 1, (
        f"DescribeDhcpOptions must resolve the shared id {made_a['DhcpOptionsId']!r} to exactly "
        f"one set; got {len(opts)}"
    )
    assert opts[0]["DhcpOptionsId"] == made_a["DhcpOptionsId"], (
        f"DescribeDhcpOptions returned {opts[0]['DhcpOptionsId']!r} for a lookup of "
        f"{made_a['DhcpOptionsId']!r}"
    )


# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _delete_net(ec2, kind: str, ident: str) -> None:
    """Delete one network resource, retrying while a dependency drains.

    A subnet holding a live ENI raises DependencyViolation and a VPC holding a subnet does the same,
    so a teardown that fires once loses the race against an instance that is still shutting down.
    """
    call = {"vpc": lambda: ec2.delete_vpc(VpcId=ident),
            "subnet": lambda: ec2.delete_subnet(SubnetId=ident),
            "sg": lambda: ec2.delete_security_group(GroupId=ident),
            "eni": lambda: ec2.delete_network_interface(NetworkInterfaceId=ident)}[kind]
    last = None
    for _ in range(30):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            if "NotFound" in str(exc):
                return
            last = exc
            time.sleep(5)
    raise last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
