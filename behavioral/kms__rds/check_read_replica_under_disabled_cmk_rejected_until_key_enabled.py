"""read-replica-under-disabled-cmk-rejected-until-key-enabled."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-under-disabled-cmk-rejected-until-key-enabled"
GROUP = "read-replica-encryption"
SERVICES = ["kms", "rds"]

_CLASS = "db.t4g.micro"
_TAG = [{"Key": "sim2real", "Value": "rds-replica-disabled-cmk"}]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _new_key(ctx, kms, purpose: str) -> tuple:
    """A customer managed key of this check, scheduled for deletion as the last teardown."""
    meta = kms.create_key(Description=f"sim2real replica {purpose} key",
                          Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _TAG])["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{meta['KeyId']}",
                        meta["Arn"]), f"CreateKey returned an ARN of an unexpected form: {meta['Arn']!r}"
    return meta["KeyId"], meta["Arn"]


def _key_state(kms, key_id: str) -> str:
    return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A same-Region read replica asked to use a disabled customer key other than its source's is
    refused and creates nothing; once the key is enabled the identical call yields a replica under it.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstanceReadReplica.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/enabling-keys.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    source_key_id, source_key_arn = _new_key(ctx, kms, "source")
    replica_key_id, replica_key_arn = _new_key(ctx, kms, "replica")

    group = ctx.unique_name("sim2real-keysrc-net-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real replica check",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda g=group: _delete_subnet_group(rds, g))

    version = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"][0][
        "EngineVersion"]
    source = ctx.unique_name("sim2real-keysrc-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="mysql", EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=group, MultiAZ=False,
        PubliclyAccessible=False, BackupRetentionPeriod=1, DeletionProtection=False,
        StorageEncrypted=True, KmsKeyId=source_key_arn, Tags=_TAG,
    )
    ctx.on_cleanup(lambda s=source: _delete_instance(rds, s))
    src = _wait_available(ctx, rds, source)
    assert src.get("KmsKeyId") == source_key_arn, (
        f"the source must be encrypted under its own key; got KmsKeyId={src.get('KmsKeyId')!r}"
    )

    kms.disable_key(KeyId=replica_key_id)
    _poll(lambda: _key_state(kms, replica_key_id), lambda s: s == "Disabled", _budget_s(ctx, 120.0),
          "the replica key to be disabled")

    replica = ctx.unique_name("sim2real-keyrep-").lower()
    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(lambda r=replica: _delete_instance(rds, r))
    request = dict(DBInstanceIdentifier=replica, SourceDBInstanceIdentifier=source,
                   DBInstanceClass=_CLASS, PubliclyAccessible=False, KmsKeyId=replica_key_arn, Tags=_TAG)
    got = _refusal(lambda: rds.create_db_instance_read_replica(**request))
    assert got == ("KMSKeyNotAccessibleFault",
                   f"The specified KMS key [{replica_key_arn}] does not exist, is not enabled or you do "
                   f"not have permissions to access it."), (
        f"a replica under a disabled key must be refused for the key; got {got!r}"
    )
    absent = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=replica))
    assert absent == ("DBInstanceNotFound", f"DBInstance {replica} not found."), (
        f"the refused replica must not exist; DescribeDBInstances gave {absent!r}"
    )

    kms.enable_key(KeyId=replica_key_id)
    _poll(lambda: _key_state(kms, replica_key_id), lambda s: s == "Enabled", _budget_s(ctx, 120.0),
          "the replica key to be enabled")
    # A re-enabled key can take a moment to reach RDS; retry only the key refusal, a few times.
    delay = 2.0
    for attempt in range(6):
        try:
            rds.create_db_instance_read_replica(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "KMSKeyNotAccessibleFault" or attempt == 5:
                raise
        time.sleep(delay)
        delay *= 2
    rep = _wait_available(ctx, rds, replica)
    assert rep.get("ReadReplicaSourceDBInstanceIdentifier") == source, (
        f"the replica must name its source; got {rep.get('ReadReplicaSourceDBInstanceIdentifier')!r}"
    )
    assert rep["StorageEncrypted"] is True and rep.get("KmsKeyId") == replica_key_arn, (
        f"the replica must be encrypted under the key it was given, not the source's; got "
        f"StorageEncrypted={rep['StorageEncrypted']!r} "
        f"KmsKeyId is replica key={rep.get('KmsKeyId') == replica_key_arn!r} "
        f"is source key={rep.get('KmsKeyId') == source_key_arn!r}"
    )
    after = _instance(rds, source)
    assert after is not None and after.get("KmsKeyId") == source_key_arn, (
        f"the source must stay on its own key; got {None if after is None else after.get('KmsKeyId')!r}"
    )
    assert _key_state(kms, source_key_id) == "Enabled", "the source key must be untouched by the replica"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
