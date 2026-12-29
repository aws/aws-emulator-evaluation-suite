"""subnet-group-network-types-follow-subnet-ip-families."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-network-types-follow-subnet-ip-families"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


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


def _wait(ctx, what: str, probe, cap_s: float = 180.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s")
        time.sleep(2)


def _ipv6_block(ctx, ec2, vpc_id: str) -> str:
    """The VPC's Amazon-provided IPv6 /56 once its association has settled."""

    def associated():
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return assoc["Ipv6CidrBlock"]
        return None

    return _wait(ctx, f"an IPv6 block on {vpc_id}", associated)


def _subnet(ctx, ec2, **kwargs) -> str:
    sid = ec2.create_subnet(
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}], **kwargs
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    return sid


def _families(ec2, subnet_id: str) -> set:
    """The network types a subnet's EC2 addressing allows a cluster to use."""
    sub = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
    if sub.get("Ipv6Native"):
        return {"ipv6"}
    has_v6 = any(a["Ipv6CidrBlockState"]["State"] == "associated"
                 for a in sub.get("Ipv6CidrBlockAssociationSet", []))
    return {"ipv4", "dual_stack"} if has_v6 else {"ipv4"}


def _read(m, name: str):
    """(group types, {subnet id: subnet types}) as DescribeSubnetGroups reports them."""
    group = m.describe_subnet_groups(SubnetGroupName=name)["SubnetGroups"][0]
    per_subnet = {s["Identifier"]: set(s["SupportedNetworkTypes"]) for s in group["Subnets"]}
    return set(group["SupportedNetworkTypes"]), per_subnet


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subnet group reports, per subnet and as a whole, the network types its subnets' EC2
    addressing allows: ipv4, ipv4 plus dual_stack, or ipv6; and a subnet that EC2 later gives an
    IPv6 block reads back as dual_stack-capable."""
    ec2 = ctx.client("ec2")
    m = ctx.client("memorydb")

    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    blocks = list(ipaddress.ip_network(_ipv6_block(ctx, ec2, vpc)).subnets(new_prefix=64))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]

    v4 = _subnet(ctx, ec2, VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=zone)
    dual = _subnet(ctx, ec2, VpcId=vpc, CidrBlock="10.62.2.0/24", Ipv6CidrBlock=str(blocks[2]),
                   AvailabilityZone=zone)
    v6 = _subnet(ctx, ec2, VpcId=vpc, Ipv6Native=True, Ipv6CidrBlock=str(blocks[3]),
                 AvailabilityZone=zone)

    # An IPv6 block is still associating for a moment after CreateSubnet returns.
    expected_subnet = {v4: {"ipv4"}, dual: {"ipv4", "dual_stack"}, v6: {"ipv6"}}
    for sid, want in expected_subnet.items():
        _wait(ctx, f"EC2 to report {sorted(want)} addressing on a subnet",
              lambda s=sid, w=want: _families(ec2, s) == w)

    layouts = {"ipv4": [v4], "dual": [dual], "ipv6": [v6], "ipv4-and-dual": [v4, dual]}
    groups = {}
    for label, members in layouts.items():
        name = ctx.unique_name(f"sim2real-sgnt-{label}-").lower()
        m.create_subnet_group(SubnetGroupName=name, SubnetIds=members, Tags=_LABEL)
        ctx.on_cleanup(_teardown(lambda n=name: m.delete_subnet_group(SubnetGroupName=n),
                                 "SubnetGroupNotFoundFault"))
        groups[label] = name

    for label, members in layouts.items():
        group_types, per_subnet = _read(m, groups[label])
        want_subnets = {sid: expected_subnet[sid] for sid in members}
        assert per_subnet == want_subnets, (
            f"group {label!r} lists its subnets' types as {per_subnet!r}, expected {want_subnets!r}"
        )
        want_group = set().union(*want_subnets.values())
        assert group_types == want_group, (
            f"group {label!r} reports SupportedNetworkTypes {sorted(group_types)!r}, "
            f"expected {sorted(want_group)!r}"
        )

    # EC2 adds an IPv6 block to the ipv4-only subnet after the group was made.
    ec2.associate_subnet_cidr_block(SubnetId=v4, Ipv6CidrBlock=str(blocks[1]))
    _wait(ctx, "the IPv6 block on the ipv4 subnet",
          lambda: _families(ec2, v4) == {"ipv4", "dual_stack"})

    def widened():
        read = _read(m, groups["ipv4"])
        return read if read[0] == {"ipv4", "dual_stack"} else None

    after = _wait(ctx, "the ipv4 group to read the subnet as dual_stack", widened)
    assert after[1] == {v4: {"ipv4", "dual_stack"}}, (
        f"after the IPv6 block, the group lists its subnet's types as {after[1]!r}"
    )
    mixed_types, mixed_subnets = _read(m, groups["ipv4-and-dual"])
    assert mixed_subnets == {v4: {"ipv4", "dual_stack"}, dual: {"ipv4", "dual_stack"}}, (
        f"the two-subnet group lists its subnets' types as {mixed_subnets!r}"
    )
    assert mixed_types == {"ipv4", "dual_stack"}, (
        f"the two-subnet group reports SupportedNetworkTypes {sorted(mixed_types)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
