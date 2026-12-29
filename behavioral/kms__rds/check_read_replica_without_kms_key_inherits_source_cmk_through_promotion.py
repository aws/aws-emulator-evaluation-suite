"""read-replica-without-kms-key-inherits-source-cmk-through-promotion."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-without-kms-key-inherits-source-cmk-through-promotion"
GROUP = "read-replica-encryption"
SERVICES = ["kms", "rds"]

_CLASS = "db.t4g.micro"
_TAG = [{"Key": "sim2real", "Value": "rds-replica-inherits-cmk"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, capped by what the runner has left for this check."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(5.0, min(want, left - 60.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s to 30 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _instance(rds, ident: str):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_available(ctx, rds, ident: str, also=lambda i: True) -> dict:
    def ready(inst):
        if inst is not None and inst["DBInstanceStatus"] in ("failed", "incompatible-parameters",
                                                             "incompatible-restore", "storage-full"):
            raise AssertionError(f"{ident} reached {inst['DBInstanceStatus']!r}")
        return inst is not None and inst["DBInstanceStatus"] == "available" and also(inst)

    return _poll(lambda: _instance(rds, ident), ready, _budget_s(ctx, 1500.0),
                 f"DB instance {ident} to be available")


def _delete_instance(rds, ident: str) -> None:
    """Delete without a final snapshot, waiting out a busy state first, then until it is gone."""
    busy = ("creating", "modifying", "backing-up", "rebooting", "configuring-enhanced-monitoring",
            "renaming", "starting", "upgrading", "storage-optimization")
    _poll(lambda: _instance(rds, ident),
          lambda i: i is None or i["DBInstanceStatus"] not in busy, 1500.0,
          f"{ident} to leave a busy state before its delete")
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                               DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _poll(lambda: _instance(rds, ident), lambda i: i is None, 1500.0, f"{ident} to be deleted")


def _delete_subnet_group(rds, name: str) -> None:
    """Delete the subnet group; an instance still being removed holds it for a short while."""
    delay = 2.0
    for attempt in range(8):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(30.0, delay * 2)


def _schedule_key_deletion(kms, key_id: str) -> None:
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A read replica created with no KmsKeyId is encrypted under its source's customer managed key,
    named by alias at the source, and keeps that key once PromoteReadReplica makes it standalone.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstanceReadReplica.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ReadRepl.Promote.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    key = kms.create_key(Description="sim2real replica key inheritance",
                         Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _TAG])
    key_id, key_arn = key["KeyMetadata"]["KeyId"], key["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of an unexpected form: {key_arn!r}"
    )
    alias = "alias/" + ctx.unique_name("sim2real-replica-cmk-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))

    group = ctx.unique_name("sim2real-replica-net-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real replica check",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda g=group: _delete_subnet_group(rds, g))

    version = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"][0][
        "EngineVersion"]
    source = ctx.unique_name("sim2real-src-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="mysql", EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=group, MultiAZ=False,
        PubliclyAccessible=False, BackupRetentionPeriod=1, DeletionProtection=False,
        StorageEncrypted=True, KmsKeyId=alias, Tags=_TAG,
    )
    ctx.on_cleanup(lambda s=source: _delete_instance(rds, s))
    src = _wait_available(ctx, rds, source)
    assert src["StorageEncrypted"] is True and src["KmsKeyId"] == key_arn, (
        f"a source created under {alias} must report that key's ARN; got "
        f"StorageEncrypted={src['StorageEncrypted']!r} KmsKeyId={src.get('KmsKeyId')!r}"
    )

    replica = ctx.unique_name("sim2real-rep-").lower()
    rds.create_db_instance_read_replica(DBInstanceIdentifier=replica, SourceDBInstanceIdentifier=source,
                                        DBInstanceClass=_CLASS, PubliclyAccessible=False, Tags=_TAG)
    ctx.on_cleanup(lambda r=replica: _delete_instance(rds, r))
    rep = _wait_available(ctx, rds, replica)
    assert rep.get("ReadReplicaSourceDBInstanceIdentifier") == source, (
        f"the replica must name its source; got {rep.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    assert rep["StorageEncrypted"] is True and rep.get("KmsKeyId") == key_arn, (
        f"a replica created with no KmsKeyId must use the source's key {key_arn!r}; got "
        f"StorageEncrypted={rep['StorageEncrypted']!r} KmsKeyId={rep.get('KmsKeyId')!r}"
    )
    meta = kms.describe_key(KeyId=rep["KmsKeyId"])["KeyMetadata"]
    assert (meta["KeyId"], meta["KeyManager"], meta["KeyState"]) == (key_id, "CUSTOMER", "Enabled"), (
        f"the replica's key must resolve in KMS to the check's enabled customer key; got "
        f"{(meta['KeyId'] == key_id, meta['KeyManager'], meta['KeyState'])!r}"
    )

    rds.promote_read_replica(DBInstanceIdentifier=replica, BackupRetentionPeriod=1)
    promoted = _wait_available(ctx, rds, replica,
                               also=lambda i: not i.get("ReadReplicaSourceDBInstanceIdentifier"))
    assert promoted["StorageEncrypted"] is True and promoted.get("KmsKeyId") == key_arn, (
        f"promotion must keep the replica's key {key_arn!r}; got "
        f"StorageEncrypted={promoted['StorageEncrypted']!r} KmsKeyId={promoted.get('KmsKeyId')!r}"
    )
    assert promoted["BackupRetentionPeriod"] == 1, (
        f"the promoted instance must keep the retention promotion set; got {promoted['BackupRetentionPeriod']!r}"
    )
    after = _poll(lambda: _instance(rds, source),
                  lambda i: i is not None and not i.get("ReadReplicaDBInstanceIdentifiers"),
                  _budget_s(ctx, 600.0), f"source {source} to stop listing the promoted replica")
    assert after["KmsKeyId"] == key_arn, (
        f"the source's key must be unchanged by the promotion; got {after.get('KmsKeyId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
