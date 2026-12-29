"""copy-encrypted-snapshot-with-another-kms-key-encrypts-the-copy-under-that-key."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-encrypted-snapshot-with-another-kms-key-encrypts-the-copy-under-that-key"
GROUP = "encryption"
SERVICES = ["docdb", "kms"]

_TAG = [{"Key": "sim2real", "Value": "docdb-copy-rekeys"}]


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
        Tags=[{"TagKey": "sim2real", "TagValue": "docdb-copy-rekeys"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:[a-z-]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key["Arn"],
    ), f"CreateKey returned an ARN of unexpected shape: {key['Arn']!r}"
    return key["Arn"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Copying an encrypted cluster snapshot with KmsKeyId naming another key yields a copy that
    is StorageEncrypted under that key, while the source snapshot keeps its own key.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/backup_restore-copy_cluster_snapshot.html
    """
    docdb = ctx.client("docdb")
    kms = ctx.client("kms")
    net = ctx.network()

    source_key = _new_key(ctx, kms, "source")
    copy_key = _new_key(ctx, kms, "copy")

    group = ctx.unique_name("sim2real-xsvc-ck-sng-").lower()
    docdb.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real docdb snapshot copy re-keying",
        SubnetIds=net.subnet_ids[:2],
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: docdb.delete_db_subnet_group(DBSubnetGroupName=g),
            "DBSubnetGroupNotFoundFault",
        )
    )

    source = ctx.unique_name("sim2real-xsvc-ck-src-").lower()
    docdb.create_db_cluster(
        DBClusterIdentifier=source,
        Engine="docdb",
        MasterUsername="ownerdb",
        MasterUserPassword=_password(),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        StorageEncrypted=True,
        KmsKeyId=source_key,
        DeletionProtection=False,
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda c=source: _drop_cluster(docdb, c), holds_earlier=True)
    _await_cluster(docdb, source, _left(ctx, 1200.0))

    snap_id = ctx.unique_name("sim2real-xsvc-ck-snap-").lower()
    docdb.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=source, Tags=_TAG
    )
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    snap = _await_snapshot(docdb, snap_id, _left(ctx, 900.0))
    assert (snap["StorageEncrypted"], snap.get("KmsKeyId")) == (True, source_key), (
        f"snapshot of the encrypted cluster reads "
        f"{(snap['StorageEncrypted'], snap.get('KmsKeyId'))!r}, expected (True, {source_key!r})"
    )

    copy_id = ctx.unique_name("sim2real-xsvc-ck-copy-").lower()
    docdb.copy_db_cluster_snapshot(
        SourceDBClusterSnapshotIdentifier=snap_id,
        TargetDBClusterSnapshotIdentifier=copy_id,
        KmsKeyId=copy_key,
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(lambda s=copy_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    copy = _await_snapshot(docdb, copy_id, _left(ctx, 900.0))

    assert (copy["StorageEncrypted"], copy.get("KmsKeyId")) == (True, copy_key), (
        f"the copy made with KmsKeyId reads "
        f"{(copy['StorageEncrypted'], copy.get('KmsKeyId'))!r}, expected (True, {copy_key!r})"
    )
    assert copy["DBClusterIdentifier"] == source, (
        f"the copy names source cluster {copy['DBClusterIdentifier']!r}, expected {source!r}"
    )
    meta = kms.describe_key(KeyId=copy["KmsKeyId"])["KeyMetadata"]
    assert (meta["Arn"], meta["KeyState"]) == (copy_key, "Enabled"), (
        f"DescribeKey on the copy's key gave {(meta['Arn'], meta['KeyState'])!r}"
    )

    after = docdb.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)[
        "DBClusterSnapshots"
    ][0]
    assert (after["StorageEncrypted"], after.get("KmsKeyId")) == (True, source_key), (
        f"the source snapshot reads {(after['StorageEncrypted'], after.get('KmsKeyId'))!r} after "
        f"the copy, expected (True, {source_key!r})"
    )

    _drop_snapshot(docdb, copy_id)
    _drop_snapshot(docdb, snap_id)
    _drop_cluster(docdb, source, _left(ctx, 900.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
