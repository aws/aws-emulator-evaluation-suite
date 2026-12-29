"""restore-from-encrypted-snapshot-lands-encrypted-behind-the-requested-security-group."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-encrypted-snapshot-lands-encrypted-behind-the-requested-security-group"
GROUP = "snapshot-restore"
SERVICES = ["ec2", "redshift"]

NODE = "ra3.large"
ADMIN = "restoreowner"
_SETTLED = ("available", "incompatible-network", "incompatible-parameters", "insufficient-capacity",
            "hardware-failure", "incompatible-restore")
AWS_OWNED_KEY = "AWS_OWNED_KMS_KEY"


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _wait(ctx, read, done, *, cap_s: float, what: str):
    """Re-read until ``done``; back off from 2 s, bounded by ``cap_s`` and the time the run has left."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 30.0))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(rs, cid):
    try:
        return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFound":
            return None
        raise


def _snapshot(rs, sid):
    try:
        return rs.describe_cluster_snapshots(SnapshotIdentifier=sid)["Snapshots"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterSnapshotNotFound":
            return None
        raise


def _until_available(ctx, rs, cid, what):
    got = _wait(ctx, lambda: _cluster(rs, cid),
                lambda c: c is not None and c["ClusterStatus"] in _SETTLED,
                cap_s=1500.0, what=what)
    assert got["ClusterStatus"] == "available", f"{what}: settled at {got['ClusterStatus']!r}"
    return got


def _remove_cluster(ctx, rs, cid) -> None:
    """Delete without a final snapshot once nothing holds the cluster, then wait until it is gone."""
    pause = 2.0
    for attempt in range(10):
        try:
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            if _code(exc) == "ClusterNotFound":
                return
            if _code(exc) != "InvalidClusterState" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait(ctx, lambda: _cluster(rs, cid), lambda c: c is None, cap_s=1500.0,
          what=f"cluster {cid} to be deleted")


def _remove_snapshot(rs, sid) -> None:
    try:
        rs.delete_cluster_snapshot(SnapshotIdentifier=sid)
    except ClientError as exc:
        if _code(exc) != "ClusterSnapshotNotFound":
            raise


def _remove_subnet_group(rs, name) -> None:
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "ClusterSubnetGroupNotFoundFault":
            raise


def _remove_group(ec2, gid) -> None:
    """Delete a security group, waiting out the network interfaces a deleted cluster still releases."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            if _code(exc) == "InvalidGroup.NotFound":
                return
            if _code(exc) != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 90.0)


def _interfaces(ec2, gid):
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "group-id", "Values": [gid]}])
    return [ni for page in pages for ni in page["NetworkInterfaces"]]


def _ips(interfaces) -> set:
    return {a["PrivateIpAddress"] for ni in interfaces for a in ni.get("PrivateIpAddresses", [])}


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster restored from an encrypted snapshot is encrypted with the snapshot's key (the
    default AWS-owned key when the source named none) and sits
    behind the VPC security group the restore named: EC2 shows its node address on that group only.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/working-with-db-encryption.html
    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_RestoreFromClusterSnapshot.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    marker = [{"Key": "sim2real", "Value": CHECK}]

    offered = {
        z["Name"]
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=NODE)
        for opt in page["OrderableClusterOptions"]
        for z in opt.get("AvailabilityZones", [])
    }
    subnets = [net.subnets[az] for az in net.availability_zones if az in offered]
    assert subnets, f"no subnet of the network sits in a zone offering {NODE}: {sorted(offered)!r}"

    groups = {}
    for role in ("source", "restored"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-rs-{role}-"), VpcId=net.vpc_id,
            Description=f"sim2real {role} cluster group",
            TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
        )["GroupId"]
        ctx.on_cleanup(lambda g=gid: _remove_group(ec2, g))
        assert gid.startswith("sg-"), f"CreateSecurityGroup returned {gid!r}"
        groups[role] = gid

    subnet_group = ctx.unique_name("sim2real-rs-restore-net-").lower()
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=subnet_group, SubnetIds=subnets,
                                   Description="sim2real restore subnets", Tags=marker)
    ctx.on_cleanup(lambda n=subnet_group: _remove_subnet_group(rs, n))

    source_id = ctx.unique_name("sim2real-rs-enc-src-").lower()
    rs.create_cluster(
        ClusterIdentifier=source_id, ClusterType="single-node", NodeType=NODE,
        MasterUsername=ADMIN, MasterUserPassword="Rs" + secrets.token_hex(10) + "Q7",
        DBName="restoredb", Encrypted=True, PubliclyAccessible=False,
        ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[groups["source"]], Tags=marker,
    )
    ctx.on_cleanup(lambda c=source_id: _remove_cluster(ctx, rs, c))
    source = _until_available(ctx, rs, source_id, f"source cluster {source_id}")
    assert source["Encrypted"] is True, f"the source cluster reports Encrypted={source['Encrypted']!r}"
    source_key = source.get("KmsKeyId")
    assert source_key == AWS_OWNED_KEY, (
        f"a cluster encrypted without a named key reports KmsKeyId={source_key!r}, not the AWS-owned key"
    )

    snapshot_id = ctx.unique_name("sim2real-rs-enc-snap-").lower()
    rs.create_cluster_snapshot(SnapshotIdentifier=snapshot_id, ClusterIdentifier=source_id,
                               Tags=marker)
    ctx.on_cleanup(lambda s=snapshot_id: _remove_snapshot(rs, s))
    snap = _wait(ctx, lambda: _snapshot(rs, snapshot_id),
                 lambda s: s is not None and s["Status"] in ("available", "failed"),
                 cap_s=1200.0, what=f"snapshot {snapshot_id}")
    assert snap["Status"] == "available", f"the snapshot settled at {snap['Status']!r}"
    assert snap["Encrypted"] is True, f"a snapshot of an encrypted cluster reports Encrypted={snap['Encrypted']!r}"

    restored_id = ctx.unique_name("sim2real-rs-enc-dst-").lower()
    rs.restore_from_cluster_snapshot(
        ClusterIdentifier=restored_id, SnapshotIdentifier=snapshot_id,
        ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[groups["restored"]],
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(lambda c=restored_id: _remove_cluster(ctx, rs, c))
    restored = _until_available(ctx, rs, restored_id, f"restored cluster {restored_id}")

    assert restored["Encrypted"] is True, (
        f"the cluster restored from an encrypted snapshot reports Encrypted={restored['Encrypted']!r}"
    )
    assert restored.get("KmsKeyId") == snap.get("KmsKeyId") == source_key, (
        f"keys differ: source {source_key!r}, snapshot {snap.get('KmsKeyId')!r}, "
        f"restored {restored.get('KmsKeyId')!r}"
    )
    attached = {g["VpcSecurityGroupId"] for g in restored["VpcSecurityGroups"]}
    assert attached == {groups["restored"]}, (
        f"the restored cluster lists groups {sorted(attached)!r}, expected only the one the restore named"
    )
    node_ips = {n["PrivateIPAddress"] for n in restored.get("ClusterNodes", []) if n.get("PrivateIPAddress")}
    assert node_ips, f"the restored cluster lists no node addresses: {restored.get('ClusterNodes')!r}"

    behind = _wait(ctx, lambda: _interfaces(ec2, groups["restored"]),
                   lambda nis: node_ips <= _ips(nis), cap_s=300.0,
                   what="the restored cluster's node addresses on the requested group's interfaces")
    for ni in behind:
        assert ni["VpcId"] == net.vpc_id and ni["SubnetId"] in subnets, (
            f"interface on the restored group sits in {ni['VpcId']!r}/{ni['SubnetId']!r}, "
            f"outside the subnet group's subnets"
        )
    on_source_group = _ips(_interfaces(ec2, groups["source"]))
    assert not (node_ips & on_source_group), (
        f"the restored cluster's node addresses {sorted(node_ips)!r} also sit on the source cluster's group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
