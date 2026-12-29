"""subnet-group-network-types-track-subnet-ipv6-association."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subnet-group-network-types-track-subnet-ipv6-association"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_VPC_ID = re.compile(r"vpc-[0-9a-f]{8,17}")
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")
_ASSOC_ID = re.compile(r"subnet-cidr-assoc-[0-9a-f]{8,17}")
_NO_IPV6 = "Cannot create Cluster with requested network type:dual_stack without subnets with ipv6 cidr."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _wait_for(ctx, read, done, what: str, cap: float = 180.0):
    """``read()`` until ``done(value)``, polling every 2 s; raises naming the last value."""
    left = ctx.time_left()
    until = time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > until:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _drop_cluster(ctx, mdb, name: str) -> None:
    """Delete a cluster an accepted request would have made, then wait until it is gone."""
    try:
        mdb.delete_cluster(ClusterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return
        raise

    def present() -> bool:
        try:
            mdb.describe_clusters(ClusterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
                return False
            raise
        return True

    _wait_for(ctx, present, lambda p: not p, f"cluster {name} was not deleted", cap=1500.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A subnet group's network types follow its subnet's live addressing: associating an IPv6
    block adds dual_stack and lets a dual_stack cluster request pass; removing it reverts both.
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    name = ctx.unique_name("sim2real-mdbtrack-").lower()
    cluster = f"{name}-c"
    absent_acl = f"{name}-acl"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert _VPC_ID.fullmatch(vpc_id), f"CreateVpc returned a VpcId of length {len(vpc_id)} off the vpc- pattern"
    vpc = _wait_for(
        ctx, lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0],
        lambda v: any(a["Ipv6CidrBlockState"]["State"] == "associated"
                      for a in v.get("Ipv6CidrBlockAssociationSet", [])),
        "the VPC's IPv6 block never associated",
    )
    block = next(a["Ipv6CidrBlock"] for a in vpc["Ipv6CidrBlockAssociationSet"]
                 if a["Ipv6CidrBlockState"]["State"] == "associated")
    sixty_four = str(next(ipaddress.ip_network(block).subnets(new_prefix=64)))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"])[0]

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.fullmatch(subnet_id), (
        f"CreateSubnet returned a SubnetId of length {len(subnet_id)} off the subnet- pattern"
    )
    ec2.get_waiter("subnet_available").wait(
        SubnetIds=[subnet_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})

    made = mdb.create_subnet_group(SubnetGroupName=name, SubnetIds=[subnet_id], Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: mdb.delete_subnet_group(SubnetGroupName=name),
                             "SubnetGroupNotFoundFault"))
    initial = set(made["SubnetGroup"]["SupportedNetworkTypes"])
    assert initial == {"ipv4"}, f"the IPv4-only group was created with types {sorted(initial)!r}"

    ctx.on_cleanup(lambda: _drop_cluster(ctx, mdb, cluster))

    def dual_stack_request():
        return mdb.create_cluster(
            ClusterName=cluster, NodeType="db.t4g.small", NumShards=1, NumReplicasPerShard=0,
            ACLName=absent_acl, SubnetGroupName=name, NetworkType="dual_stack",
            SnapshotRetentionLimit=0, Tags=_LABEL,
        )

    before = _refused(dual_stack_request)
    assert before == ("InvalidVPCNetworkStateFault", _NO_IPV6), (
        f"dual_stack on the IPv4-only group was answered {before!r}"
    )

    def group_view():
        g = mdb.describe_subnet_groups(SubnetGroupName=name)["SubnetGroups"][0]
        return set(g["SupportedNetworkTypes"]), set(g["Subnets"][0]["SupportedNetworkTypes"])

    def subnet_ipv6_states():
        sn = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
        return {a["Ipv6CidrBlockState"]["State"] for a in sn.get("Ipv6CidrBlockAssociationSet", [])}

    def association_state():
        """(state of this association or None when unlisted, states of every other one)."""
        sn = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
        rows = sn.get("Ipv6CidrBlockAssociationSet", [])
        own = [a["Ipv6CidrBlockState"]["State"] for a in rows if a["AssociationId"] == association_id]
        others = {a["Ipv6CidrBlockState"]["State"] for a in rows if a["AssociationId"] != association_id}
        return (own[0] if own else None), others

    association = ec2.associate_subnet_cidr_block(SubnetId=subnet_id, Ipv6CidrBlock=sixty_four)
    association_id = association["Ipv6CidrBlockAssociation"]["AssociationId"]
    assert _ASSOC_ID.fullmatch(association_id), (
        f"AssociateSubnetCidrBlock returned an AssociationId of length {len(association_id)} "
        "off the subnet-cidr-assoc- pattern"
    )
    _wait_for(ctx, subnet_ipv6_states, lambda s: s == {"associated"},
              "the subnet's IPv6 block never associated")

    _wait_for(ctx, group_view, lambda v: v == ({"ipv4", "dual_stack"},) * 2,
              "the subnet group never reported dual_stack after the IPv6 association")

    widened = _refused(dual_stack_request)
    assert widened == ("ACLNotFoundFault", f"ACL {absent_acl} not found"), (
        f"dual_stack after the IPv6 association was answered {widened!r}, not the ACL lookup"
    )

    removed = ec2.disassociate_subnet_cidr_block(AssociationId=association_id)
    answered = removed["Ipv6CidrBlockAssociation"]
    assert (answered["AssociationId"], answered["Ipv6CidrBlock"]) == (association_id, sixty_four), (
        f"DisassociateSubnetCidrBlock answered block {answered['Ipv6CidrBlock']!r} for a "
        "different association than the one made"
    )
    # Disassociated: this association is unlisted or reads disassociated, and no other exists.
    _wait_for(ctx, association_state, lambda v: v[0] in (None, "disassociated") and not v[1],
              "the subnet's IPv6 association never left the associated states")
    _wait_for(ctx, group_view, lambda v: v == ({"ipv4"},) * 2,
              "the subnet group still reported dual_stack after the disassociation")

    after = _refused(dual_stack_request)
    assert after == ("InvalidVPCNetworkStateFault", _NO_IPV6), (
        f"dual_stack after the IPv6 block was removed was answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
