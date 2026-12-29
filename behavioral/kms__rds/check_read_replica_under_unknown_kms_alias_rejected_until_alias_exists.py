"""read-replica-under-unknown-kms-alias-rejected-until-alias-exists."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-under-unknown-kms-alias-rejected-until-alias-exists"
GROUP = "read-replica-encryption"
SERVICES = ["kms", "rds"]

_CLASS = "db.t4g.micro"
_TAG = [{"Key": "sim2real", "Value": "rds-replica-unknown-alias"}]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A read replica whose KmsKeyId names an alias no key carries is refused and creates nothing;
    once that alias points at a customer key, the identical call makes a replica under the key's ARN.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstanceReadReplica.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/kms-alias.html
    """
    kms = ctx.client("kms")
    rds = ctx.client("rds")

    meta = kms.create_key(Description="sim2real replica alias key",
                          Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _TAG])["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of an unexpected form: {key_arn!r}"
    )

    group = ctx.unique_name("sim2real-aliassrc-net-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real replica check",
                               SubnetIds=ctx.network().subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda g=group: _delete_subnet_group(rds, g))

    version = rds.describe_db_engine_versions(Engine="mysql", DefaultOnly=True)["DBEngineVersions"][0][
        "EngineVersion"]
    source = ctx.unique_name("sim2real-aliassrc-").lower()
    rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="mysql", EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp2", MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=group, MultiAZ=False,
        PubliclyAccessible=False, BackupRetentionPeriod=1, DeletionProtection=False,
        StorageEncrypted=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda s=source: _delete_instance(rds, s))
    _wait_available(ctx, rds, source)

    alias = "alias/" + ctx.unique_name("sim2real-replica-alias-")
    replica = ctx.unique_name("sim2real-aliasrep-").lower()
    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(lambda r=replica: _delete_instance(rds, r))
    request = dict(DBInstanceIdentifier=replica, SourceDBInstanceIdentifier=source,
                   DBInstanceClass=_CLASS, PubliclyAccessible=False, KmsKeyId=alias, Tags=_TAG)
    got = _refusal(lambda: rds.create_db_instance_read_replica(**request))
    assert got == ("KMSKeyNotAccessibleFault",
                   f"The specified KMS key [{alias}] does not exist, is not enabled or you do "
                   f"not have permissions to access it."), (
        f"a replica under an alias no key carries must be refused for the key; got {got!r}"
    )
    absent = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=replica))
    assert absent == ("DBInstanceNotFound", f"DBInstance {replica} not found."), (
        f"the refused replica must not exist; DescribeDBInstances gave {absent!r}"
    )

    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))
    # A new alias can take a moment to resolve outside KMS; retry only the key refusal, a few times.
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
    assert rep["StorageEncrypted"] is True and rep.get("KmsKeyId") == key_arn, (
        f"the replica must report the ARN of the key the alias names; got "
        f"StorageEncrypted={rep['StorageEncrypted']!r} KmsKeyId is that key={rep.get('KmsKeyId') == key_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
