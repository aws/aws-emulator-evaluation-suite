"""restore-encrypted-snapshot-with-another-kms-key-rekeys-the-restored-cluster."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-encrypted-snapshot-with-another-kms-key-rekeys-the-restored-cluster"
GROUP = "encryption"
SERVICES = ["docdb", "kms"]

_TAG = [{"Key": "sim2real", "Value": "docdb-restore-rekeys"}]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion in 7 days; an already pending key is accepted once read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _password() -> str:
    pool = string.ascii_letters + string.digits
    return "Pw" + "".join(secrets.choice(pool) for _ in range(18))


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


def _cluster(docdb, cid: str):
    """The cluster's description, or None once DescribeDBClusters reports it not found."""
    try:
        return docdb.describe_db_clusters(DBClusterIdentifier=cid)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _await_cluster(docdb, cid: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = _cluster(docdb, cid)
        if desc is not None and desc["Status"] == "available":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"cluster {cid!r} not available after {budget_s:.0f}s: "
                f"{None if desc is None else desc['Status']!r}"
            )
        time.sleep(2)


def _await_snapshot(docdb, sid: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            snap = docdb.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=sid)[
                "DBClusterSnapshots"
            ][0]
        except ClientError as exc:
            # A snapshot just accepted may not describe yet; keep polling until the deadline.
            if exc.response["Error"]["Code"] != "DBClusterSnapshotNotFoundFault":
                raise
        else:
            status = snap["Status"]
            if status == "available":
                return snap
        if time.monotonic() > deadline:
            raise AssertionError(
                f"snapshot {sid!r} not available after {budget_s:.0f}s: {status!r}"
            )
        time.sleep(2)


def _drop_cluster(docdb, cid: str, budget_s: float = 900.0) -> None:
    """Delete the cluster without a final snapshot and wait until it no longer describes."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        desc = _cluster(docdb, cid)
        if desc is None:
            return
        if desc["Status"] == "deleting":
            break
        try:
            docdb.delete_db_cluster(DBClusterIdentifier=cid, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    while _cluster(docdb, cid) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cid!r} still describes after {budget_s:.0f}s")
        time.sleep(2)


def _drop_snapshot(docdb, sid: str) -> None:
    docdb.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=sid)


def _new_key(ctx, kms, purpose: str) -> str:
    """A fresh symmetric key, scheduled for deletion at the end; returns its ARN."""
    key = kms.create_key(
        Description=f"sim2real docdb {purpose} key",
        Tags=[{"TagKey": "sim2real", "TagValue": "docdb-restore-rekeys"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:[a-z-]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key["Arn"],
    ), f"CreateKey returned an ARN of unexpected shape: {key['Arn']!r}"
    return key["Arn"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Restoring a snapshot encrypted under one key with KmsKeyId naming a second key yields a
    cluster encrypted by the second key; the snapshot keeps the first.

    Reference: https://docs.aws.amazon.com/documentdb/latest/developerguide/API_RestoreDBClusterFromSnapshot.html
    """
    docdb = ctx.client("docdb")
    kms = ctx.client("kms")
    net = ctx.network()

    first_key = _new_key(ctx, kms, "source")
    second_key = _new_key(ctx, kms, "restore")

    group = ctx.unique_name("sim2real-xsvc-rr-sng-").lower()
    docdb.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real docdb restore re-keying",
        SubnetIds=net.subnet_ids[:2],
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: docdb.delete_db_subnet_group(DBSubnetGroupName=g),
            "DBSubnetGroupNotFoundFault",
        )
    )

    source = ctx.unique_name("sim2real-xsvc-rr-src-").lower()
    created = docdb.create_db_cluster(
        DBClusterIdentifier=source,
        Engine="docdb",
        MasterUsername="ownerdb",
        MasterUserPassword=_password(),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        StorageEncrypted=True,
        KmsKeyId=first_key,
        DeletionProtection=False,
        Tags=_TAG,
    )["DBCluster"]
    ctx.on_cleanup(lambda c=source: _drop_cluster(docdb, c), holds_earlier=True)
    assert created.get("KmsKeyId") == first_key, (
        f"source cluster created with KmsKeyId={created.get('KmsKeyId')!r}, expected {first_key!r}"
    )
    _await_cluster(docdb, source, _left(ctx, 1200.0))

    snap_id = ctx.unique_name("sim2real-xsvc-rr-snap-").lower()
    docdb.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=source, Tags=_TAG
    )
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    snap = _await_snapshot(docdb, snap_id, _left(ctx, 900.0))
    assert (snap["StorageEncrypted"], snap.get("KmsKeyId")) == (True, first_key), (
        f"snapshot of the encrypted cluster reads "
        f"{(snap['StorageEncrypted'], snap.get('KmsKeyId'))!r}, expected (True, {first_key!r})"
    )

    restored_id = ctx.unique_name("sim2real-xsvc-rr-dst-").lower()
    docdb.restore_db_cluster_from_snapshot(
        DBClusterIdentifier=restored_id,
        SnapshotIdentifier=snap_id,
        Engine="docdb",
        DBSubnetGroupName=group,
        KmsKeyId=second_key,
        DeletionProtection=False,
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda c=restored_id: _drop_cluster(docdb, c), holds_earlier=True)
    restored = _await_cluster(docdb, restored_id, _left(ctx, 1200.0))

    assert (restored["StorageEncrypted"], restored.get("KmsKeyId")) == (True, second_key), (
        f"cluster restored with the second key reads "
        f"{(restored['StorageEncrypted'], restored.get('KmsKeyId'))!r}, expected (True, {second_key!r})"
    )
    meta = kms.describe_key(KeyId=restored["KmsKeyId"])["KeyMetadata"]
    assert (meta["Arn"], meta["KeyState"]) == (second_key, "Enabled"), (
        f"DescribeKey on the restored cluster's key gave {(meta['Arn'], meta['KeyState'])!r}"
    )

    after = docdb.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)[
        "DBClusterSnapshots"
    ][0]
    assert after.get("KmsKeyId") == first_key, (
        f"the source snapshot's key changed after the restore: {after.get('KmsKeyId')!r}"
    )
    source_now = _cluster(docdb, source)
    assert source_now is not None and source_now.get("KmsKeyId") == first_key, (
        f"the source cluster's key now reads {None if source_now is None else source_now.get('KmsKeyId')!r}"
    )

    # Both clusters are deleted together here, so the teardowns only confirm they are gone.
    for cid in (restored_id, source):
        docdb.delete_db_cluster(DBClusterIdentifier=cid, SkipFinalSnapshot=True)
    _drop_snapshot(docdb, snap_id)
    for cid in (restored_id, source):
        _drop_cluster(docdb, cid, _left(ctx, 900.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
