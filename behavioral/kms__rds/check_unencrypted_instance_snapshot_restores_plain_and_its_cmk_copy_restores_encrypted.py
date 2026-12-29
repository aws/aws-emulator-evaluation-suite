"""unencrypted-instance-snapshot-restores-plain-and-its-cmk-copy-restores-encrypted."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unencrypted-instance-snapshot-restores-plain-and-its-cmk-copy-restores-encrypted"
GROUP = "snapshot-restore-encryption"
SERVICES = ["kms", "rds"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_CLASS = "db.t4g.micro"


def _teardown(undo, *gone_codes):
    """A cleanup that runs ``undo`` and raises unless the error says the resource is gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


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


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _snapshot(rds, ident):
    try:
        return rds.describe_db_snapshots(DBSnapshotIdentifier=ident)["DBSnapshots"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBSnapshotNotFound":
            return None
        raise


def _drop_instance(ctx, rds, ident):
    """Delete an instance without a final snapshot and wait until it no longer exists."""
    current = _instance(rds, ident)
    if current is None:
        return
    if current["DBInstanceStatus"] != "deleting":
        _await(ctx, lambda: _instance(rds, ident),
               lambda d: d is None or d["DBInstanceStatus"] in ("available", "failed",
                                                                "incompatible-parameters",
                                                                "storage-full", "stopped"),
               f"instance {ident} to settle before its delete")
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _await(ctx, lambda: _instance(rds, ident), lambda d: d is None,
           f"instance {ident} to be gone")


def _drop_snapshot(ctx, rds, ident):
    """Delete a manual snapshot once it is no longer being created, and wait until it is gone."""
    snap = _await(ctx, lambda: _snapshot(rds, ident),
                  lambda s: s is None or s["Status"] != "creating",
                  f"snapshot {ident} to finish creating")
    if snap is None:
        return
    try:
        rds.delete_db_snapshot(DBSnapshotIdentifier=ident)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSnapshotNotFound":
            raise
    _await(ctx, lambda: _snapshot(rds, ident), lambda s: s is None,
           f"snapshot {ident} to be gone")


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


def _restore(rds, ident, snapshot_id, subnet_group):
    rds.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=ident, DBSnapshotIdentifier=snapshot_id, DBInstanceClass=_CLASS,
        DBSubnetGroupName=subnet_group, PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=0, DeletionProtection=False, Tags=_TAGS,
    )


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An unencrypted DB snapshot restores to an unencrypted instance, since the restore takes no
    encryption member, while its copy made under a customer KMS key restores to an instance
    encrypted under that same key.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_CopySnapshot.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    key = kms.create_key(Description="sim2real snapshot copy encryption key",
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
                               DBSubnetGroupDescription="sim2real restore encryption",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda n=subnet_group: _drop_subnet_group(rds, n))

    source = ctx.unique_name("sim2real-xsvc-src-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="postgres", DBInstanceClass=_CLASS,
        AllocatedStorage=20, MasterUsername="restoreowner",
        MasterUserPassword=secrets.token_hex(16), StorageEncrypted=False,
        DBSubnetGroupName=subnet_group, PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=0, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda i=source: _drop_instance(ctx, rds, i))
    src = _await(ctx, lambda: _instance(rds, source),
                 lambda d: d is not None and d["DBInstanceStatus"] == "available",
                 f"source instance {source} to be available")
    assert src["StorageEncrypted"] is False, (
        f"the source was created with StorageEncrypted=False but reads {src['StorageEncrypted']!r}"
    )

    plain_snap = ctx.unique_name("sim2real-xsvc-plain-").lower()
    rds.create_db_snapshot(DBSnapshotIdentifier=plain_snap, DBInstanceIdentifier=source,
                           Tags=_TAGS)
    ctx.on_cleanup(lambda s=plain_snap: _drop_snapshot(ctx, rds, s))
    plain = _await(ctx, lambda: _snapshot(rds, plain_snap),
                   lambda s: s is not None and s["Status"] == "available",
                   f"snapshot {plain_snap} to be available")
    assert plain["Encrypted"] is False and "KmsKeyId" not in plain, (
        f"a snapshot of an unencrypted instance must be unencrypted: Encrypted="
        f"{plain['Encrypted']!r} KmsKeyId present={'KmsKeyId' in plain!r}"
    )
    rds.delete_db_instance(DBInstanceIdentifier=source, SkipFinalSnapshot=True,
                           DeleteAutomatedBackups=True)

    sealed_snap = ctx.unique_name("sim2real-xsvc-sealed-").lower()
    copied = rds.copy_db_snapshot(SourceDBSnapshotIdentifier=plain_snap,
                                  TargetDBSnapshotIdentifier=sealed_snap, KmsKeyId=key_arn,
                                  Tags=_TAGS)["DBSnapshot"]
    ctx.on_cleanup(lambda s=sealed_snap: _drop_snapshot(ctx, rds, s))
    assert copied["Encrypted"] is True and copied["KmsKeyId"] == key_arn, (
        f"CopyDBSnapshot with KmsKeyId must answer an encrypted copy under that key: "
        f"Encrypted={copied.get('Encrypted')!r} key matches={copied.get('KmsKeyId') == key_arn!r}"
    )

    plain_restore = ctx.unique_name("sim2real-xsvc-rplain-").lower()
    _restore(rds, plain_restore, plain_snap, subnet_group)
    ctx.on_cleanup(lambda i=plain_restore: _drop_instance(ctx, rds, i))

    sealed = _await(ctx, lambda: _snapshot(rds, sealed_snap),
                    lambda s: s is not None and s["Status"] == "available",
                    f"encrypted copy {sealed_snap} to be available")
    assert sealed["Encrypted"] is True and sealed["KmsKeyId"] == key_arn, (
        f"the available copy must stay encrypted under the CMK: Encrypted="
        f"{sealed['Encrypted']!r} key matches={sealed.get('KmsKeyId') == key_arn!r}"
    )
    sealed_restore = ctx.unique_name("sim2real-xsvc-rsealed-").lower()
    _restore(rds, sealed_restore, sealed_snap, subnet_group)
    ctx.on_cleanup(lambda i=sealed_restore: _drop_instance(ctx, rds, i))

    from_plain = _await(ctx, lambda: _instance(rds, plain_restore),
                        lambda d: d is not None and d["DBInstanceStatus"] == "available",
                        f"instance {plain_restore} restored from the unencrypted snapshot")
    from_sealed = _await(ctx, lambda: _instance(rds, sealed_restore),
                         lambda d: d is not None and d["DBInstanceStatus"] == "available",
                         f"instance {sealed_restore} restored from the encrypted copy")

    assert from_plain["StorageEncrypted"] is False and "KmsKeyId" not in from_plain, (
        f"an instance restored from an unencrypted snapshot must be unencrypted: StorageEncrypted="
        f"{from_plain['StorageEncrypted']!r} KmsKeyId present={'KmsKeyId' in from_plain!r}"
    )
    assert from_sealed["StorageEncrypted"] is True and from_sealed["KmsKeyId"] == key_arn, (
        f"an instance restored from the CMK copy must be encrypted under that CMK: "
        f"StorageEncrypted={from_sealed['StorageEncrypted']!r} "
        f"key matches={from_sealed.get('KmsKeyId') == key_arn!r}"
    )
    for restored in (from_plain, from_sealed):
        assert restored["MasterUsername"] == "restoreowner", (
            f"a restore keeps the snapshot's admin login; got {restored['MasterUsername']!r}"
        )
        assert restored["DBInstanceClass"] == _CLASS, (
            f"restored class was {restored['DBInstanceClass']!r}, expected {_CLASS!r}"
        )
    resolved = kms.describe_key(KeyId=from_sealed["KmsKeyId"])["KeyMetadata"]
    assert resolved["KeyId"] == key_id and resolved["KeyState"] == "Enabled", (
        f"the restored instance's KmsKeyId must resolve in KMS to the enabled CMK: "
        f"same key={resolved['KeyId'] == key_id!r} state={resolved['KeyState']!r}"
    )

    for ident in (plain_restore, sealed_restore, source):
        _drop_instance(ctx, rds, ident)
    for ident in (sealed_snap, plain_snap):
        _drop_snapshot(ctx, rds, ident)
    gone = _instance(rds, sealed_restore)
    assert gone is None, f"the encrypted restore still reads back after its delete: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
