"""empty-aurora-cluster-endpoints-stay-creating-until-a-writer-joins."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "empty-aurora-cluster-endpoints-stay-creating-until-a-writer-joins"
GROUP = "endpoints"
SERVICES = ["ec2", "rds"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_ENGINE = "aurora-mysql"
_KLASS = "db.t4g.medium"


def _guarded(delete, *gone_codes: str):
    """Wrap ``delete`` so its own not-found codes pass and every other failure raises."""

    def call() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_for(read, ok, *, label: str, limit_s: float):
    """Poll ``read`` until ``ok`` holds, backing off from 1 s to 20 s; raise past ``limit_s``."""
    stop = time.monotonic() + limit_s
    nap = 1.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached within {limit_s:.0f}s, last saw {seen!r}")
        time.sleep(nap)
        nap = min(nap * 2, 20.0)


def _describe_cluster(rds, name):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
        return None


def _describe_instance(rds, name):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
        return None


def _builtin_endpoints(rds, name):
    """{endpoint type: status} for the cluster's WRITER and READER endpoints."""
    rows = rds.describe_db_cluster_endpoints(DBClusterIdentifier=name)["DBClusterEndpoints"]
    return {r["EndpointType"]: r["Status"] for r in rows if r["EndpointType"] in ("WRITER", "READER")}


def _group_enis(ec2, vpc, group):
    """Network interfaces in ``vpc`` that carry security group ``group``."""
    pager = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-id", "Values": [group]}]
    )
    return [eni for page in pager for eni in page["NetworkInterfaces"]]


def _release_group(ec2, vpc, group):
    """Delete the security group after the last interface holding it is gone."""
    _wait_for(lambda: _group_enis(ec2, vpc, group), lambda found: not found,
              label="interfaces released", limit_s=900)
    ec2.delete_security_group(GroupId=group)


def _vpc_with_subnets(ctx, ec2, rds):
    """A tagged VPC, a subnet in each zone that offers the class (up to three), and a group."""
    can_run = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=_ENGINE, DBInstanceClass=_KLASS
    ):
        for row in page["OrderableDBInstanceOptions"]:
            can_run.update(az["Name"] for az in row["AvailabilityZones"])
    live = ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])
    zones = sorted(z["ZoneName"] for z in live["AvailabilityZones"] if z["ZoneName"] in can_run)
    assert len(zones) >= 2, f"two zones must offer {_KLASS}; found {zones!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [_LABEL]}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet_ids = []
    for n, az in enumerate(zones[:3]):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.62.{16 * n}.0/20", AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [_LABEL]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_guarded(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                                "InvalidSubnetID.NotFound"))
        subnet_ids.append(subnet)
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-epsg-"), Description="sim2real endpoint status",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": [_LABEL]}],
    )["GroupId"]
    ctx.on_cleanup(_guarded(lambda: _release_group(ec2, vpc, group), "InvalidGroup.NotFound"))
    return vpc, subnet_ids, group


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An available Aurora cluster with no DB instance keeps its writer and reader endpoints in
    'creating' and places no interface in its VPC; adding a writer makes both endpoints available.

    Reference: https://repost.aws/knowledge-center/aurora-endpoints-creating-status
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    vpc, subnet_ids, group = _vpc_with_subnets(ctx, ec2, rds)

    sng = ctx.unique_name("sim2real-xsvc-epsn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=sng, DBSubnetGroupDescription="sim2real endpoint status",
        SubnetIds=subnet_ids, Tags=[_LABEL],
    )
    ctx.on_cleanup(_guarded(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=sng),
                            "DBSubnetGroupNotFoundFault"))

    cluster = ctx.unique_name("sim2real-xsvc-epc-")

    def _remove_cluster():
        rds.delete_db_cluster(DBClusterIdentifier=cluster, SkipFinalSnapshot=True)
        _wait_for(lambda: _describe_cluster(rds, cluster), lambda c: c is None,
                  label="cluster gone", limit_s=900)

    rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine=_ENGINE, MasterUsername="sim2real",
        MasterUserPassword="Ep" + secrets.token_hex(12), DBSubnetGroupName=sng,
        VpcSecurityGroupIds=[group], BackupRetentionPeriod=1, Tags=[_LABEL],
    )
    ctx.on_cleanup(_guarded(_remove_cluster, "DBClusterNotFoundFault"))
    _wait_for(lambda: _describe_cluster(rds, cluster),
              lambda c: c is not None and c["Status"] == "available",
              label="cluster available", limit_s=900)

    # The empty cluster is at rest: three reads apart must agree that both endpoints wait.
    for _ in range(3):
        states = _builtin_endpoints(rds, cluster)
        assert states == {"WRITER": "creating", "READER": "creating"}, (
            f"endpoints of a cluster with no instance read {states!r}, expected both 'creating'"
        )
        members = _describe_cluster(rds, cluster)["DBClusterMembers"]
        assert members == [], f"the empty cluster lists members {members!r}"
        time.sleep(2)
    stray = _group_enis(ec2, vpc, group)
    assert stray == [], f"{len(stray)} interface(s) carry the group before any instance exists"

    writer = ctx.unique_name("sim2real-xsvc-epw-")

    def _remove_writer():
        rds.delete_db_instance(DBInstanceIdentifier=writer, SkipFinalSnapshot=True)
        _wait_for(lambda: _describe_instance(rds, writer), lambda i: i is None,
                  label="writer gone", limit_s=1200)

    rds.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=cluster, Engine=_ENGINE,
        DBInstanceClass=_KLASS, Tags=[_LABEL],
    )
    ctx.on_cleanup(_guarded(_remove_writer, "DBInstanceNotFound"))
    inst = _wait_for(lambda: _describe_instance(rds, writer),
                     lambda i: i is not None and i["DBInstanceStatus"] == "available",
                     label="writer available", limit_s=1500)

    states = _wait_for(lambda: _builtin_endpoints(rds, cluster),
                       lambda s: s == {"WRITER": "available", "READER": "available"},
                       label="endpoints available", limit_s=600)
    assert states["WRITER"] == "available", f"writer endpoint ended {states!r}"
    members = _describe_cluster(rds, cluster)["DBClusterMembers"]
    writers = [m["DBInstanceIdentifier"] for m in members if m["IsClusterWriter"]]
    assert writers == [writer], f"cluster writer members are {len(writers)} entries, expected the new one"

    enis = _wait_for(lambda: _group_enis(ec2, vpc, group), lambda found: len(found) >= 1,
                     label="an interface carrying the group", limit_s=300)
    outside = [e["SubnetId"] for e in enis if e["SubnetId"] not in subnet_ids]
    assert outside == [], f"interfaces sit outside the cluster's subnets: {outside!r}"
    zones = {e["AvailabilityZone"] for e in enis}
    assert inst["AvailabilityZone"] in zones, (
        f"writer zone {inst['AvailabilityZone']!r} not among interface zones {sorted(zones)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
