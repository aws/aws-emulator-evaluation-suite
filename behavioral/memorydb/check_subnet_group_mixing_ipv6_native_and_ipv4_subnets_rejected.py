"""subnet-group-mixing-ipv6-native-and-ipv4-subnets-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-mixing-ipv6-native-and-ipv4-subnets-rejected"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_MIXED = "All the subnets in the SubnetGroup should be either ipv6 native or ipv4 native"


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


def _refusal(call):
    """The (code, message) ``call`` is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _ipv6_block(ctx, ec2, vpc_id: str) -> str:
    """The VPC's Amazon-provided IPv6 /56 once its association has settled."""
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        for assoc in vpc.get("Ipv6CidrBlockAssociationSet", []):
            if assoc["Ipv6CidrBlockState"]["State"] == "associated":
                return assoc["Ipv6CidrBlock"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{vpc_id} had no associated IPv6 block within {cap:.0f}s")
        time.sleep(2)


def _subnet(ctx, ec2, **kwargs) -> str:
    sid = ec2.create_subnet(
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}], **kwargs
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    return sid


def _await_subnet_ipv6(ctx, ec2, subnet_ids: list) -> None:
    """Wait until every subnet reads an associated IPv6 block, within the check's budget."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        subnets = ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
        pending = sorted(
            s["SubnetId"] for s in subnets
            if not any(a["Ipv6CidrBlockState"]["State"] == "associated"
                       for a in s.get("Ipv6CidrBlockAssociationSet", []))
        )
        if len(subnets) == len(subnet_ids) and not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(pending)} subnet(s) had no associated IPv6 block "
                                 f"within {cap:.0f}s")
        time.sleep(2)


def _members(m, name: str) -> set:
    group = m.describe_subnet_groups(SubnetGroupName=name)["SubnetGroups"][0]
    return {s["Identifier"] for s in group["Subnets"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet group holds IPv6-native or IPv4-addressed subnets, never both: CreateSubnetGroup and
    UpdateSubnetGroup refuse a mix with SubnetNotAllowedFault and change nothing, while two
    IPv6-native subnets, or a dual-stack plus an ipv4 subnet, are accepted."""
    ec2 = ctx.client("ec2")
    m = ctx.client("memorydb")

    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    blocks = list(ipaddress.ip_network(_ipv6_block(ctx, ec2, vpc)).subnets(new_prefix=64))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the Region lists {len(zones)} available zone(s): {zones!r}"

    v4 = _subnet(ctx, ec2, VpcId=vpc, CidrBlock="10.63.1.0/24", AvailabilityZone=zones[1])
    dual = _subnet(ctx, ec2, VpcId=vpc, CidrBlock="10.63.2.0/24", Ipv6CidrBlock=str(blocks[2]),
                   AvailabilityZone=zones[0])
    v6a = _subnet(ctx, ec2, VpcId=vpc, Ipv6Native=True, Ipv6CidrBlock=str(blocks[3]),
                  AvailabilityZone=zones[0])
    v6b = _subnet(ctx, ec2, VpcId=vpc, Ipv6Native=True, Ipv6CidrBlock=str(blocks[4]),
                  AvailabilityZone=zones[1])
    _await_subnet_ipv6(ctx, ec2, [dual, v6a, v6b])

    v6_group = ctx.unique_name("sim2real-sgmix-v6-").lower()
    m.create_subnet_group(SubnetGroupName=v6_group, SubnetIds=[v6a, v6b], Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: m.delete_subnet_group(SubnetGroupName=v6_group),
                             "SubnetGroupNotFoundFault"))
    dual_group = ctx.unique_name("sim2real-sgmix-dual-").lower()
    m.create_subnet_group(SubnetGroupName=dual_group, SubnetIds=[dual], Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: m.delete_subnet_group(SubnetGroupName=dual_group),
                             "SubnetGroupNotFoundFault"))
    assert _members(m, v6_group) == {v6a, v6b}, "the IPv6-native group does not hold both subnets"

    mixed = ctx.unique_name("sim2real-sgmix-bad-").lower()
    ctx.on_cleanup(_teardown(lambda: m.delete_subnet_group(SubnetGroupName=mixed),
                             "SubnetGroupNotFoundFault"))
    got = _refusal(lambda: m.create_subnet_group(SubnetGroupName=mixed, SubnetIds=[dual, v6a],
                                                 Tags=_LABEL))
    assert got == ("SubnetNotAllowedFault", _MIXED), (
        f"CreateSubnetGroup over a dual-stack and an IPv6-native subnet was answered {got!r}"
    )
    absent = _refusal(lambda: m.describe_subnet_groups(SubnetGroupName=mixed))
    assert absent == ("SubnetGroupNotFoundFault", f"Subnet group {mixed} not found."), (
        f"the refused group reads back as {absent!r}"
    )

    got = _refusal(lambda: m.update_subnet_group(SubnetGroupName=dual_group, SubnetIds=[dual, v6a]))
    assert got == ("SubnetNotAllowedFault", _MIXED), (
        f"adding an IPv6-native subnet to the dual-stack group was answered {got!r}"
    )
    kept = _members(m, dual_group)
    assert kept == {dual}, f"the refused update left the dual-stack group holding {kept!r}"

    got = _refusal(lambda: m.update_subnet_group(SubnetGroupName=v6_group, SubnetIds=[v6a, v4]))
    assert got == ("SubnetNotAllowedFault", _MIXED), (
        f"adding an ipv4 subnet to the IPv6-native group was answered {got!r}"
    )
    kept = _members(m, v6_group)
    assert kept == {v6a, v6b}, f"the refused update left the IPv6-native group holding {kept!r}"

    m.update_subnet_group(SubnetGroupName=dual_group, SubnetIds=[dual, v4])
    deadline = time.monotonic() + 60
    widened = _members(m, dual_group)
    while widened != {dual, v4} and time.monotonic() < deadline:
        time.sleep(2)
        widened = _members(m, dual_group)
    assert widened == {dual, v4}, (
        f"adding an ipv4 subnet to the dual-stack group left it holding {widened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
