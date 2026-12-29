"""clone-of-encrypted-cluster-without-kms-key-inherits-source-key."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "clone-of-encrypted-cluster-without-kms-key-inherits-source-key"
GROUP = "cloning"
SERVICES = ["rds"]


def _until(ctx, read, done, what: str, cap_s: float = 1200.0, margin_s: float = 240.0):
    """Poll ``read()`` until ``done(value)``; backs off from 2 s to 20 s, raises at the deadline."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - margin_s))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster(rds, cluster_id: str):
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _gone(rds, cluster_id: str) -> bool:
    try:
        rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return True
        raise
    return False


def _drop_cluster(ctx, rds, cluster_id: str):
    """Delete the cluster without a final snapshot and wait until it is gone."""

    def undo() -> None:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                raise
        _until(ctx, lambda: _gone(rds, cluster_id), bool, f"cluster {cluster_id} deleted", 600.0, 20.0)

    return undo


def _instance_gone(rds, instance_id: str) -> bool:
    try:
        rds.describe_db_instances(DBInstanceIdentifier=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return True
        raise
    return False


def _drop_instance(ctx, rds, instance_id: str):
    """Delete the writer instance and wait until it is gone, so its cluster can go next."""

    def undo() -> None:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        _until(ctx, lambda: _instance_gone(rds, instance_id), bool,
               f"instance {instance_id} deleted", 600.0, 20.0)

    return undo


def _drop_group(rds, name: str):
    def undo() -> None:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    return undo


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A copy-on-write clone of an encrypted Aurora cluster needs no KmsKeyId: omitted, the clone
    is encrypted with the source cluster's own key and joins the source's clone group.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBClusterToPointInTime.html
    """
    rds = ctx.client("rds")
    source_id = ctx.unique_name("sim2real-cln-src-").lower()
    writer_id = ctx.unique_name("sim2real-cln-wr-").lower()
    clone_id = ctx.unique_name("sim2real-cln-dst-").lower()
    group = ctx.unique_name("sim2real-cln-sng-").lower()

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnet group for an encrypted clone",
        SubnetIds=ctx.network().subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_group(rds, group))

    rds.create_db_cluster(
        DBClusterIdentifier=source_id,
        Engine="aurora-postgresql",
        MasterUsername="appowner",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=group,
        StorageEncrypted=True,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_cluster(ctx, rds, source_id), holds_earlier=True)
    # A copy-on-write clone needs a source cluster with a healthy instance.
    rds.create_db_instance(
        DBInstanceIdentifier=writer_id,
        DBClusterIdentifier=source_id,
        DBInstanceClass="db.t4g.medium",
        Engine="aurora-postgresql",
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_instance(ctx, rds, writer_id), holds_earlier=True)
    _until(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=writer_id)["DBInstances"][0],
           lambda i: i["DBInstanceStatus"] == "available", "writer instance available")
    source = _until(ctx, lambda: _cluster(rds, source_id),
                    lambda c: c["Status"] == "available", "source cluster available")
    assert source["StorageEncrypted"] is True, (
        f"the source cluster reads StorageEncrypted={source['StorageEncrypted']!r}"
    )
    source_key = source.get("KmsKeyId", "")
    assert source_key.startswith(f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"), (
        f"the encrypted source names no key ARN of this account: {source_key!r}"
    )

    rds.restore_db_cluster_to_point_in_time(
        DBClusterIdentifier=clone_id,
        SourceDBClusterIdentifier=source_id,
        RestoreType="copy-on-write",
        UseLatestRestorableTime=True,
        DBSubnetGroupName=group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_cluster(ctx, rds, clone_id), holds_earlier=True)
    clone = _until(ctx, lambda: _cluster(rds, clone_id),
                   lambda c: c["Status"] == "available", "clone available")

    assert clone["StorageEncrypted"] is True, (
        f"the clone of an encrypted cluster reads StorageEncrypted={clone['StorageEncrypted']!r}"
    )
    assert clone.get("KmsKeyId") == source_key, (
        f"the clone is encrypted with {clone.get('KmsKeyId')!r}, not the source's {source_key!r}"
    )
    clone_group = clone.get("CloneGroupId")
    assert isinstance(clone_group, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", clone_group
    ), f"the clone's clone group id {clone_group!r} is not a lower-case UUID"
    source_now = _until(ctx, lambda: _cluster(rds, source_id),
                        lambda c: c.get("CloneGroupId"), "source joins a clone group")
    assert clone.get("CloneGroupId") == source_now["CloneGroupId"], (
        f"clone group {clone.get('CloneGroupId')!r} differs from the source's "
        f"{source_now['CloneGroupId']!r}"
    )
    assert clone["DBClusterIdentifier"] == clone_id and clone["Engine"] == source["Engine"], (
        f"the clone reads id {clone['DBClusterIdentifier']!r} engine {clone['Engine']!r}"
    )

    # Both clusters go here, inside the body's budget; the teardowns only catch a failure.
    rds.delete_db_cluster(DBClusterIdentifier=clone_id, SkipFinalSnapshot=True)
    rds.delete_db_instance(DBInstanceIdentifier=writer_id, SkipFinalSnapshot=True)
    _until(ctx, lambda: _gone(rds, clone_id), bool, "clone deleted", 900.0, 30.0)
    _until(ctx, lambda: _instance_gone(rds, writer_id), bool, "writer deleted", 900.0, 30.0)
    rds.delete_db_cluster(DBClusterIdentifier=source_id, SkipFinalSnapshot=True)
    _until(ctx, lambda: _gone(rds, source_id), bool, "source cluster deleted", 900.0, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
