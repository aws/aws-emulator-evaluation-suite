"""serverless-v2-cluster-restore-with-kms-key-encrypts-an-unencrypted-snapshot."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-v2-cluster-restore-with-kms-key-encrypts-an-unencrypted-snapshot"
GROUP = "snapshot-restore-encryption"
SERVICES = ["kms", "rds"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ENGINE = "aurora-postgresql"
_SCALING = {"MinCapacity": 0.5, "MaxCapacity": 1.0}


def _await(ctx, read, done, what, cap_s=1500.0):
    """Poll ``read`` until ``done`` holds, backing off from 2 s; raise naming ``what``."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 120.0))
    pause, last = 2.0, None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _cluster_snapshot(rds, ident):
    try:
        return rds.describe_db_cluster_snapshots(
            DBClusterSnapshotIdentifier=ident)["DBClusterSnapshots"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return None
        raise


def _drop_cluster(ctx, rds, ident):
    """Delete a cluster without a final snapshot and wait until it no longer exists."""
    current = _cluster(rds, ident)
    if current is None:
        return
    if current["Status"] != "deleting":
        _await(ctx, lambda: _cluster(rds, ident),
               lambda c: c is None or c["Status"] in ("available", "stopped",
                                                      "inaccessible-encryption-credentials"),
               f"cluster {ident} to settle before its delete")
        try:
            rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                raise
    _await(ctx, lambda: _cluster(rds, ident), lambda c: c is None, f"cluster {ident} to be gone")


def _drop_cluster_snapshot(ctx, rds, ident):
    """Delete a manual cluster snapshot once it has finished creating, then wait until it is gone."""
    snap = _await(ctx, lambda: _cluster_snapshot(rds, ident),
                  lambda s: s is None or s["Status"] != "creating",
                  f"cluster snapshot {ident} to finish creating")
    if snap is None:
        return
    try:
        rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=ident)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
            raise
    _await(ctx, lambda: _cluster_snapshot(rds, ident), lambda s: s is None,
           f"cluster snapshot {ident} to be gone")


def _drop_subnet_group(rds, name):
    """Delete a DB subnet group, retrying a bounded number of times while it is still in use."""
    pause = 2.0
    for attempt in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _retire_key(kms, key_id):
    """Schedule the key for deletion; an already-pending key counts as done only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Restoring an unencrypted Aurora Serverless v2 cluster snapshot with a KmsKeyId yields a
    cluster encrypted under that key, while the same restore without one stays unencrypted.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBClusterFromSnapshot.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-restore-snapshot.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    key = kms.create_key(Description="sim2real cluster restore encryption key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    assert _KEY_ID.fullmatch(key_id), f"CreateKey KeyId is not a key UUID: length {len(key_id)}"
    key_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}"
    assert re.fullmatch(key_form, key_arn), (
        "CreateKey Arn must be this account's and Region's key ARN ending in the returned KeyId"
    )

    subnet_group = ctx.unique_name("sim2real-xsvc-rds-sng-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=subnet_group,
                               DBSubnetGroupDescription="sim2real cluster restore encryption",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda n=subnet_group: _drop_subnet_group(rds, n))

    source = ctx.unique_name("sim2real-xsvc-csrc-").lower()
    rds.create_db_cluster(
        DBClusterIdentifier=source, Engine=_ENGINE, MasterUsername="clusterowner",
        MasterUserPassword=secrets.token_hex(16), StorageEncrypted=False,
        DBSubnetGroupName=subnet_group, ServerlessV2ScalingConfiguration=_SCALING,
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda c=source: _drop_cluster(ctx, rds, c))
    src = _await(ctx, lambda: _cluster(rds, source),
                 lambda c: c is not None and c["Status"] == "available",
                 f"source cluster {source} to be available")
    assert src["StorageEncrypted"] is False, (
        f"the source was created with StorageEncrypted=False but reads {src['StorageEncrypted']!r}"
    )

    snap_id = ctx.unique_name("sim2real-xsvc-csnap-").lower()
    rds.create_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id,
                                   DBClusterIdentifier=source, Tags=_TAGS)
    ctx.on_cleanup(lambda s=snap_id: _drop_cluster_snapshot(ctx, rds, s))
    snap = _await(ctx, lambda: _cluster_snapshot(rds, snap_id),
                  lambda s: s is not None and s["Status"] == "available",
                  f"cluster snapshot {snap_id} to be available")
    assert snap["StorageEncrypted"] is False, (
        f"a snapshot of an unencrypted cluster must be unencrypted; got {snap['StorageEncrypted']!r}"
    )
    rds.delete_db_cluster(DBClusterIdentifier=source, SkipFinalSnapshot=True)

    common = dict(SnapshotIdentifier=snap_id, Engine=_ENGINE, DBSubnetGroupName=subnet_group,
                  ServerlessV2ScalingConfiguration=_SCALING, DeletionProtection=False,
                  Tags=_TAGS)
    plain_id = ctx.unique_name("sim2real-xsvc-cplain-").lower()
    rds.restore_db_cluster_from_snapshot(DBClusterIdentifier=plain_id, **common)
    ctx.on_cleanup(lambda c=plain_id: _drop_cluster(ctx, rds, c))
    keyed_id = ctx.unique_name("sim2real-xsvc-ckeyed-").lower()
    rds.restore_db_cluster_from_snapshot(DBClusterIdentifier=keyed_id, KmsKeyId=key_arn, **common)
    ctx.on_cleanup(lambda c=keyed_id: _drop_cluster(ctx, rds, c))

    plain = _await(ctx, lambda: _cluster(rds, plain_id),
                   lambda c: c is not None and c["Status"] == "available",
                   f"cluster {plain_id} restored without a key")
    keyed = _await(ctx, lambda: _cluster(rds, keyed_id),
                   lambda c: c is not None and c["Status"] == "available",
                   f"cluster {keyed_id} restored with the CMK")

    assert plain["StorageEncrypted"] is False and "KmsKeyId" not in plain, (
        f"a restore of an unencrypted snapshot with no KmsKeyId must stay unencrypted: "
        f"StorageEncrypted={plain['StorageEncrypted']!r} KmsKeyId present={'KmsKeyId' in plain!r}"
    )
    assert keyed["StorageEncrypted"] is True and keyed.get("KmsKeyId") == key_arn, (
        f"a restore with KmsKeyId must be encrypted under that key: StorageEncrypted="
        f"{keyed['StorageEncrypted']!r} key matches={keyed.get('KmsKeyId') == key_arn!r}"
    )
    for restored in (plain, keyed):
        scaling = restored.get("ServerlessV2ScalingConfiguration", {})
        got = {"MinCapacity": scaling.get("MinCapacity"), "MaxCapacity": scaling.get("MaxCapacity")}
        assert got == _SCALING, f"restored scaling was {got!r}, expected {_SCALING!r}"
        assert restored["MasterUsername"] == "clusterowner", (
            f"a restore keeps the snapshot's admin login; got {restored['MasterUsername']!r}"
        )
    resolved = kms.describe_key(KeyId=keyed["KmsKeyId"])["KeyMetadata"]
    assert resolved["KeyId"] == key_id and resolved["KeyState"] == "Enabled", (
        f"the restored cluster's KmsKeyId must resolve in KMS to the enabled CMK: "
        f"same key={resolved['KeyId'] == key_id!r} state={resolved['KeyState']!r}"
    )

    for ident in (keyed_id, plain_id, source):
        _drop_cluster(ctx, rds, ident)
    _drop_cluster_snapshot(ctx, rds, snap_id)
    gone = _cluster(rds, keyed_id)
    assert gone is None, f"the encrypted restore still reads back after its delete: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
