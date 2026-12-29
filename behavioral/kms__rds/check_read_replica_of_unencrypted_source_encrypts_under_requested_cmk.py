"""read-replica-of-unencrypted-source-encrypts-under-requested-cmk."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-of-unencrypted-source-encrypts-under-requested-cmk"
GROUP = "read-replica-encryption"
SERVICES = ["kms", "rds"]

_CLASS = "db.t4g.micro"
_TAG = [{"Key": "sim2real", "Value": "rds-replica-encrypts-plain-source"}]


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A same-Region read replica of an unencrypted MySQL instance, given a customer managed key, is
    created encrypted under that key while its source stays unencrypted and lists it as a replica.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstanceReadReplica.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    key = kms.create_key(Description="sim2real replica of a plain source",
                         Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _TAG])
    key_id, key_arn = key["KeyMetadata"]["KeyId"], key["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of an unexpected form: {key_arn!r}"
    )

    group = ctx.unique_name("sim2real-plainsrc-net-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real replica check",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda g=group: _delete_subnet_group(rds, g))

    version = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"][0][
        "EngineVersion"]
    source = ctx.unique_name("sim2real-plainsrc-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="mysql", EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=group, MultiAZ=False,
        PubliclyAccessible=False, BackupRetentionPeriod=1, DeletionProtection=False,
        StorageEncrypted=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda s=source: _delete_instance(rds, s))
    src = _wait_available(ctx, rds, source)
    assert src["StorageEncrypted"] is False and "KmsKeyId" not in src, (
        f"the source must be unencrypted with no key; got StorageEncrypted={src['StorageEncrypted']!r} "
        f"KmsKeyId present={'KmsKeyId' in src!r}"
    )

    replica = ctx.unique_name("sim2real-plainrep-").lower()
    created = rds.create_db_instance_read_replica(
        DBInstanceIdentifier=replica, SourceDBInstanceIdentifier=source, DBInstanceClass=_CLASS,
        PubliclyAccessible=False, KmsKeyId=key_arn, Tags=_TAG,
    )["DBInstance"]
    ctx.on_cleanup(lambda r=replica: _delete_instance(rds, r))
    assert created["DBInstanceIdentifier"] == replica, (
        f"the create answer must name the replica; got {created['DBInstanceIdentifier']!r}"
    )
    rep = _wait_available(ctx, rds, replica)
    assert rep.get("ReadReplicaSourceDBInstanceIdentifier") == source, (
        f"the replica must name its source; got {rep.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    assert rep["StorageEncrypted"] is True and rep.get("KmsKeyId") == key_arn, (
        f"the replica must be encrypted under the requested key; got "
        f"StorageEncrypted={rep['StorageEncrypted']!r} KmsKeyId is the key={rep.get('KmsKeyId') == key_arn!r}"
    )
    meta = kms.describe_key(KeyId=rep["KmsKeyId"])["KeyMetadata"]
    assert (meta["KeyId"], meta["KeyManager"], meta["KeyState"]) == (key_id, "CUSTOMER", "Enabled"), (
        f"the replica's key must resolve in KMS to the check's enabled customer key; got "
        f"{(meta['KeyId'] == key_id, meta['KeyManager'], meta['KeyState'])!r}"
    )
    listed = _poll(lambda: _instance(rds, source),
                   lambda i: i is not None and replica in i.get("ReadReplicaDBInstanceIdentifiers", []),
                   _budget_s(ctx, 300.0), f"source {source} to list its replica")
    assert listed["ReadReplicaDBInstanceIdentifiers"] == [replica], (
        f"the source must list exactly its one replica; got {listed['ReadReplicaDBInstanceIdentifiers']!r}"
    )
    assert listed["StorageEncrypted"] is False and "KmsKeyId" not in listed, (
        f"the source must stay unencrypted; got StorageEncrypted={listed['StorageEncrypted']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
