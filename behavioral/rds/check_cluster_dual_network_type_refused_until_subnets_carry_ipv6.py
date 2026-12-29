"""cluster-dual-network-type-refused-until-subnets-carry-ipv6."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cluster-dual-network-type-refused-until-subnets-carry-ipv6'
GROUP = 'cluster-modify'
SERVICES = ['rds']

_TAG = [{"Key": "sim2real", "Value": "cluster-dual-stack"}]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, reserve: float = 60.0) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(5.0, left - reserve)


def _poll(ctx, read, done, what: str, cap: float = 900.0):
    """Read until ``done(value)``; back off from 2 s to 15 s and raise at the deadline."""
    deadline = time.monotonic() + min(cap, _left(ctx))
    pause, value = 2.0, None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _cluster(rds, ident: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]


def _drop_cluster(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise

    def gone() -> bool:
        try:
            _cluster(rds, ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"deleted cluster {ident} disappearing")


def _delete_with_retry(ctx, fn, not_found: str) -> None:
    """Delete, waiting out DependencyViolation while released network interfaces detach."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9 or _left(ctx, 30.0) <= 5.0:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster refuses NetworkType DUAL while the subnet group's subnets are IPv4-only and
    the cluster stays IPV4; once both subnets carry an IPv6 block the same request is accepted.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )[:2]
    assert len(zones) == 2, f"the region offers {len(zones)} available zone(s); two are needed"

    vpc = ec2.create_vpc(
        CidrBlock="10.42.0.0/16", AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(ctx, lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    def vpc_v6():
        assoc = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
        return [a["Ipv6CidrBlock"] for a in assoc if a["Ipv6CidrBlockState"]["State"] == "associated"]

    vpc_block = ipaddress.IPv6Network(_poll(ctx, vpc_v6, bool, "the VPC's IPv6 block associating", cap=300.0)[0])
    v6_subnets = list(vpc_block.subnets(new_prefix=64))[:2]

    subnets = []
    for index, zone in enumerate(zones):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.42.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_with_retry(ctx, lambda: ec2.delete_subnet(SubnetId=s),
                                                        "InvalidSubnetID.NotFound"))
        subnets.append(sid)

    group = ctx.unique_name("sim2real-dual-sn-")
    made = rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real dual-stack", SubnetIds=subnets, Tags=_TAG,
    )["DBSubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))
    assert made["SupportedNetworkTypes"] == ["IPV4"], (
        f"an IPv4-only subnet group reports SupportedNetworkTypes={made['SupportedNetworkTypes']!r}"
    )

    ident = ctx.unique_name("sim2real-dual-")
    rds.create_db_cluster(
        DBClusterIdentifier=ident, Engine="aurora-postgresql", MasterUsername="dualadmin",
        MasterUserPassword="Dual-" + ctx.unique_name("p")[-16:], DBSubnetGroupName=group, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, ident))
    ready = _poll(ctx, lambda: _cluster(rds, ident), lambda c: c["Status"] == "available",
                  f"cluster {ident} reaching available")
    assert ready["NetworkType"] == "IPV4", f"a cluster on IPv4-only subnets reports {ready['NetworkType']!r}"

    refused = _refusal(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=ident, NetworkType="DUAL", ApplyImmediately=True))
    assert refused == (
        "NetworkTypeNotSupported",
        f"The requested DB subnet group {group} isn't compatible with the modification to DUAL network "
        "type. The supported network types for the DB subnet group are: [IPV4].",
    ), f"DUAL on IPv4-only subnets gave {refused!r}"
    after_refusal = _cluster(rds, ident)
    assert after_refusal["NetworkType"] == "IPV4" and not after_refusal.get("PendingModifiedValues"), (
        f"the refused change left NetworkType={after_refusal['NetworkType']!r}, "
        f"pending={after_refusal.get('PendingModifiedValues')!r}"
    )

    for sid, block in zip(subnets, v6_subnets):
        ec2.associate_subnet_cidr_block(SubnetId=sid, Ipv6CidrBlock=str(block))

    def group_types():
        return rds.describe_db_subnet_groups(DBSubnetGroupName=group)["DBSubnetGroups"][0]["SupportedNetworkTypes"]

    types = _poll(ctx, group_types, lambda t: "DUAL" in t, "the subnet group reporting DUAL support", cap=300.0)
    assert sorted(types) == ["DUAL", "IPV4"], f"a dual-stack subnet group reports {types!r}"

    rds.modify_db_cluster(DBClusterIdentifier=ident, NetworkType="DUAL", ApplyImmediately=True)
    dual = _poll(ctx, lambda: _cluster(rds, ident),
                 lambda c: c["Status"] == "available" and c["NetworkType"] == "DUAL",
                 "the cluster reporting NetworkType DUAL")
    assert not dual.get("PendingModifiedValues"), (
        f"the accepted network change left pending values: {dual.get('PendingModifiedValues')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
