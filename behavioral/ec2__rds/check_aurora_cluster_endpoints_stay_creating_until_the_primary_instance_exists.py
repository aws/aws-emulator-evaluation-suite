"""aurora-cluster-endpoints-stay-creating-until-the-primary-instance-exists."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-cluster-endpoints-stay-creating-until-the-primary-instance-exists"
GROUP = "endpoints"
SERVICES = ["ec2", "rds"]

_CIDR = "10.72.0.0/16"
_SUBNETS = ("10.72.1.0/24", "10.72.2.0/24")


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 120.0))


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done`` holds, backing off from 2 s; raise with the last read on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_net(fn, missing: str) -> None:
    """Delete a network piece; DependencyViolation waits for released ENIs, 10 attempts at most."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _vpc_with_two_zones(ctx, ec2, name: str):
    found = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    zones = sorted(z["ZoneName"] for z in found)
    assert len(zones) >= 2, f"{len(zones)} availability zone(s) available; a cluster needs two"
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _delete_net(lambda: ec2.delete_vpc(VpcId=v),
                                             "InvalidVpcID.NotFound"))
    subnets = []
    for zone, cidr in zip(zones[:2], _SUBNETS):
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sub: _delete_net(lambda: ec2.delete_subnet(SubnetId=s),
                                                 "InvalidSubnetID.NotFound"))
        subnets.append(sub)
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real aurora group without ingress", VpcId=vpc,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(lambda g=group: _delete_net(lambda: ec2.delete_security_group(GroupId=g),
                                               "InvalidGroup.NotFound"))
    return vpc, subnets, group


def _endpoint_status(rds, cluster: str) -> dict:
    """{endpoint type: (status, address)} of the cluster's built-in endpoints."""
    found = rds.describe_db_cluster_endpoints(DBClusterIdentifier=cluster)["DBClusterEndpoints"]
    return {e["EndpointType"]: (e["Status"], e["Endpoint"])
            for e in found if e["EndpointType"] in ("WRITER", "READER")}


def _gone(read, missing: str, what: str) -> None:
    def status():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return None
            raise

    _poll(status, lambda s: s is None, what, 1500.0)


def _drop_instance(rds, ident: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _gone(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0][
        "DBInstanceStatus"], "DBInstanceNotFound", "the writer instance's deletion")


def _drop_cluster(rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _gone(lambda: rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]["Status"],
          "DBClusterNotFoundFault", "the cluster's deletion")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Aurora cluster made through the API has no instance, so its writer and reader
    endpoints read creating; they turn available, at the same addresses, only once the cluster
    holds its primary instance.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.CreateInstance.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-xsvc-aep-")
    vpc, subnets, group = _vpc_with_two_zones(ctx, ec2, name)

    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real aurora subnets",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_net(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                                       "DBSubnetGroupNotFoundFault"))

    rds.create_db_cluster(
        DBClusterIdentifier=name, Engine="aurora-postgresql", MasterUsername="dbadmin",
        MasterUserPassword=f"P{uuid.uuid4().hex}", DBSubnetGroupName=name,
        VpcSecurityGroupIds=[group], BackupRetentionPeriod=1, DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_cluster(rds, name))
    cluster = _poll(lambda: rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0],
                    lambda c: c["Status"] == "available", "the empty cluster becoming available",
                    _budget(ctx, 900.0))
    assert cluster.get("DBClusterMembers") == [], (
        f"a cluster created without an instance lists members {cluster.get('DBClusterMembers')!r}"
    )
    placed = rds.describe_db_subnet_groups(DBSubnetGroupName=name)["DBSubnetGroups"][0]["VpcId"]
    assert placed == vpc, f"the cluster's subnet group is in VPC {placed!r}, not the check's own"

    # The labels RDS defines: identifier, endpoint kind, a cluster label, region; the domain is
    # the partition's own.
    suffix = rf"[a-z0-9]+\.{re.escape(ctx.region)}\.rds\.[a-z0-9.-]+"
    assert re.fullmatch(rf"{re.escape(name)}\.cluster-{suffix}", cluster["Endpoint"]), (
        f"the cluster's writer endpoint {cluster['Endpoint']!r} is not <name>.cluster-<id>.<region> form"
    )
    assert re.fullmatch(rf"{re.escape(name)}\.cluster-ro-{suffix}", cluster["ReaderEndpoint"]), (
        f"the cluster's reader endpoint {cluster['ReaderEndpoint']!r} is not <name>.cluster-ro-<id> form"
    )

    # Read in the state the claim is about: the cluster available and holding no member.
    empty = _endpoint_status(rds, name)
    assert empty == {"WRITER": ("creating", cluster["Endpoint"]),
                     "READER": ("creating", cluster["ReaderEndpoint"])}, (
        f"an available cluster with no instance has built-in endpoints {empty!r}, expected both "
        f"creating at the cluster's own addresses"
    )

    writer = f"{name}-w"
    rds.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=name, Engine="aurora-postgresql",
        DBInstanceClass="db.t4g.medium", PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_instance(rds, writer))

    # Each read takes the endpoints first and the cluster's members second; members only grow
    # here, so an endpoint seen available while the later read lists no member breaks the claim.
    pairs = []

    def endpoints_then_members():
        seen = _endpoint_status(rds, name)
        listed = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0][
            "DBClusterMembers"]
        status = rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
            "DBInstanceStatus"]
        pairs.append((seen, [m["DBInstanceIdentifier"] for m in listed]))
        return status

    _poll(endpoints_then_members, lambda s: s == "available",
          "the primary instance becoming available", _budget(ctx, 1200.0))
    early = [(seen, listed) for seen, listed in pairs
             if not listed and any(s == "available" for s, _ in seen.values())]
    assert not early, f"endpoints read available while the cluster had no member: {early!r}"

    final = _poll(lambda: _endpoint_status(rds, name),
                  lambda e: {t: s for t, (s, _) in e.items()} == {"WRITER": "available",
                                                                  "READER": "available"},
                  "both built-in endpoints becoming available", _budget(ctx, 600.0))
    assert final == {"WRITER": ("available", cluster["Endpoint"]),
                     "READER": ("available", cluster["ReaderEndpoint"])}, (
        f"once the instance existed the built-in endpoints moved: {final!r}"
    )
    members = rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]["DBClusterMembers"]
    assert [(m["DBInstanceIdentifier"], m["IsClusterWriter"]) for m in members] == [(writer, True)], (
        f"cluster members are {members!r}, expected the one writer instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
