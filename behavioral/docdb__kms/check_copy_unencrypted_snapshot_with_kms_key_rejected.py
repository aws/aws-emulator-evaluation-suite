"""copy-unencrypted-snapshot-with-kms-key-rejected."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-unencrypted-snapshot-with-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["docdb", "kms"]

_TAG = [{"Key": "sim2real", "Value": "docdb-copy-refuses-key"}]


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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyDBClusterSnapshot of an unencrypted snapshot refuses a KmsKeyId with
    InvalidParameterValue and creates no copy; the same copy without KmsKeyId succeeds unencrypted.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/backup_restore-copy_cluster_snapshot.html
    """
    docdb = ctx.client("docdb")
    kms = ctx.client("kms")
    net = ctx.network()

    key = kms.create_key(
        Description="sim2real docdb copy refusal key",
        Tags=[{"TagKey": "sim2real", "TagValue": "docdb-copy-refuses-key"}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:[a-z-]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"

    group = ctx.unique_name("sim2real-xsvc-cr-sng-").lower()
    docdb.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real docdb snapshot copy refusal",
        SubnetIds=net.subnet_ids[:2],
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: docdb.delete_db_subnet_group(DBSubnetGroupName=g),
            "DBSubnetGroupNotFoundFault",
        )
    )

    source = ctx.unique_name("sim2real-xsvc-cr-src-").lower()
    docdb.create_db_cluster(
        DBClusterIdentifier=source,
        Engine="docdb",
        MasterUsername="ownerdb",
        MasterUserPassword=_password(),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        StorageEncrypted=False,
        DeletionProtection=False,
        Tags=_TAG,
    )
    ctx.on_cleanup(lambda c=source: _drop_cluster(docdb, c), holds_earlier=True)
    _await_cluster(docdb, source, _left(ctx, 1200.0))

    snap_id = ctx.unique_name("sim2real-xsvc-cr-snap-").lower()
    docdb.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=source, Tags=_TAG
    )
    ctx.on_cleanup(
        _teardown(lambda s=snap_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    snap = _await_snapshot(docdb, snap_id, _left(ctx, 900.0))
    assert snap["StorageEncrypted"] is False, (
        f"snapshot of an unencrypted cluster reads StorageEncrypted={snap['StorageEncrypted']!r}"
    )

    refused_id = ctx.unique_name("sim2real-xsvc-cr-keyed-").lower()
    # Registered before the call, so a copy a target wrongly accepts is still deleted.
    ctx.on_cleanup(
        _teardown(lambda s=refused_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    got = _refusal(
        lambda: docdb.copy_db_cluster_snapshot(
            SourceDBClusterSnapshotIdentifier=snap_id,
            TargetDBClusterSnapshotIdentifier=refused_id,
            KmsKeyId=key_arn,
            Tags=_TAG,
        )
    )
    expected = ("InvalidParameterValue", "Copying unencrypted cluster with encryption is not supported")
    assert got == expected, f"copying an unencrypted snapshot with KmsKeyId gave {got!r}, expected {expected!r}"

    absent = _refusal(
        lambda: docdb.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=refused_id)
    )
    expected_absent = ("DBClusterSnapshotNotFoundFault", f"DBClusterSnapshot not found: {refused_id}")
    assert absent == expected_absent, (
        f"the refused copy left something behind: describing it gave {absent!r}, "
        f"expected {expected_absent!r}"
    )

    # The legal neighbour: the same copy with no KmsKeyId is accepted and stays unencrypted.
    plain_id = ctx.unique_name("sim2real-xsvc-cr-plain-").lower()
    docdb.copy_db_cluster_snapshot(
        SourceDBClusterSnapshotIdentifier=snap_id,
        TargetDBClusterSnapshotIdentifier=plain_id,
        Tags=_TAG,
    )
    ctx.on_cleanup(
        _teardown(lambda s=plain_id: _drop_snapshot(docdb, s), "DBClusterSnapshotNotFoundFault"),
        holds_earlier=True,
    )
    plain = _await_snapshot(docdb, plain_id, _left(ctx, 900.0))
    assert (plain["StorageEncrypted"], "KmsKeyId" in plain) == (False, False), (
        f"the copy without KmsKeyId reads StorageEncrypted={plain['StorageEncrypted']!r}, "
        f"KmsKeyId={plain.get('KmsKeyId')!r}"
    )

    _drop_snapshot(docdb, plain_id)
    _drop_snapshot(docdb, snap_id)
    _drop_cluster(docdb, source, _left(ctx, 900.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
