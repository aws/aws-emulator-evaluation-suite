"""create-cluster-network-type-without-matching-subnets-rejected."""
from __future__ import annotations

import ipaddress
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-network-type-without-matching-subnets-rejected"
GROUP = "clusters"
SERVICES = ["memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_VPC_ID = re.compile(r"vpc-[0-9a-f]{8,17}")
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")
_NO_NATIVE = ("Cannot create Cluster with requested network type:ipv6 without ipv6 native "
              "subnets with ipv6 cidr.")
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


def _until(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))


def _drop_cluster(ctx, mdb, name: str) -> None:
    """Delete a cluster an accepted request would have made, then wait until it is gone."""
    try:
        mdb.delete_cluster(ClusterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return
        raise
    until = _until(ctx, 1500.0)
    while True:
        try:
            mdb.describe_clusters(ClusterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"cluster {name} was still present when cleanup ran out of time")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses an ipv6 or dual_stack NetworkType whose subnet group lacks matching
    subnets and creates nothing; matching pairs, and the group once widened, pass to the ACL lookup.
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    prefix = ctx.unique_name("sim2real-mdbntype-").lower()
    cluster = f"{prefix}-c"
    absent_acl = f"{prefix}-acl"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert _VPC_ID.fullmatch(vpc_id), f"CreateVpc returned a VpcId of length {len(vpc_id)} off the vpc- pattern"
    until = _until(ctx, 120.0)
    while True:
        vpc = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
        ready = [a["Ipv6CidrBlock"] for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
                 if a["Ipv6CidrBlockState"]["State"] == "associated"]
        if ready:
            break
        assert time.monotonic() < until, f"the VPC's IPv6 block never associated: {vpc!r}"
        time.sleep(2)
    sixty_fours = list(ipaddress.ip_network(ready[0]).subnets(new_prefix=64))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"])[0]

    def subnet(**addressing) -> str:
        sid = ec2.create_subnet(
            VpcId=vpc_id, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}], **addressing,
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert _SUBNET_ID.fullmatch(sid), (
            f"CreateSubnet returned a SubnetId of length {len(sid)} off the subnet- pattern"
        )
        ec2.get_waiter("subnet_available").wait(
            SubnetIds=[sid], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
        return sid

    def group(suffix: str, ids: list[str]) -> str:
        name = f"{prefix}-{suffix}"
        mdb.create_subnet_group(SubnetGroupName=name, SubnetIds=ids, Tags=_LABEL)
        ctx.on_cleanup(_teardown(lambda: mdb.delete_subnet_group(SubnetGroupName=name),
                                 "SubnetGroupNotFoundFault"))
        return name

    ipv4_only = subnet(CidrBlock="10.63.1.0/24")
    dual = subnet(CidrBlock="10.63.2.0/24", Ipv6CidrBlock=str(sixty_fours[0]))
    native = subnet(Ipv6Native=True, Ipv6CidrBlock=str(sixty_fours[1]))
    ipv4_group = group("v4", [ipv4_only])
    dual_group = group("dual", [dual])
    native_group = group("v6", [native])

    # Registered before any create, so a request a target wrongly accepts is still removed.
    ctx.on_cleanup(lambda: _drop_cluster(ctx, mdb, cluster))

    def create(subnet_group: str, network_type: str):
        return mdb.create_cluster(
            ClusterName=cluster, NodeType="db.t4g.small", NumShards=1, NumReplicasPerShard=0,
            ACLName=absent_acl, SubnetGroupName=subnet_group, NetworkType=network_type,
            SnapshotRetentionLimit=0, Tags=_LABEL,
        )

    acl_missing = ("ACLNotFoundFault", f"ACL {absent_acl} not found")
    for subnet_group, network_type, expected in (
        (ipv4_group, "ipv6", ("InvalidVPCNetworkStateFault", _NO_NATIVE)),
        (ipv4_group, "dual_stack", ("InvalidVPCNetworkStateFault", _NO_IPV6)),
        (dual_group, "ipv6", ("InvalidVPCNetworkStateFault", _NO_NATIVE)),
        (ipv4_group, "ipv4", acl_missing),
        (dual_group, "dual_stack", acl_missing),
        (native_group, "ipv6", acl_missing),
    ):
        got = _refused(lambda g=subnet_group, t=network_type: create(g, t))
        assert got == expected, (
            f"NetworkType {network_type} on subnet group {subnet_group} was answered {got!r}, "
            f"expected {expected!r}"
        )

    no_cluster = ("ClusterNotFoundFault", f"Cluster {cluster} not found.")
    gone = _refused(lambda: mdb.describe_clusters(ClusterName=cluster))
    assert gone == no_cluster, f"after the refused creates DescribeClusters answered {gone!r}"

    # Adding a dual-stack subnet lets the identical dual_stack request past the network rule.
    mdb.update_subnet_group(SubnetGroupName=ipv4_group, SubnetIds=[ipv4_only, dual])
    until = _until(ctx, 60.0)
    while True:
        read = mdb.describe_subnet_groups(SubnetGroupName=ipv4_group)["SubnetGroups"][0]
        if "dual_stack" in read["SupportedNetworkTypes"]:
            break
        assert time.monotonic() < until, f"the widened group never reported dual_stack: {read!r}"
        time.sleep(2)
    got = _refused(lambda: create(ipv4_group, "dual_stack"))
    assert got == acl_missing, (
        f"dual_stack on the widened group was answered {got!r}, expected {acl_missing!r}"
    )
    gone = _refused(lambda: mdb.describe_clusters(ClusterName=cluster))
    assert gone == no_cluster, f"after the request on the widened group DescribeClusters answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
