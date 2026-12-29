"""backup-keeps-its-creation-key-after-the-table-switches-keys."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "backup-keeps-its-creation-key-after-the-table-switches-keys"
GROUP = "encryption"
SERVICES = ["dynamodb", "kms"]

# Upper bound on the restore and key-switch waits; each wait is also capped by the runner's time left.
_BUDGET_S = 1500.0
_TAG = {"Key": "sim2real", "Value": CHECK}
_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _until(ctx, read, done, what: str, wanted_s: float = _BUDGET_S):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the cap runs out."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already pending key counts as done only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone, so the key it uses outlives it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _drop_backup(ddb, arn: str) -> None:
    """Delete the backup and wait until DescribeBackup no longer finds it."""
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise
    deadline = time.monotonic() + 120.0
    while True:
        try:
            ddb.describe_backup(BackupArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "BackupNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the backup was still described 120 s after its delete")
        time.sleep(2.0)


def _take_backup(ddb, table: str, name: str) -> str:
    """CreateBackup, retried while a new table answers that backups are still being enabled."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ddb.create_backup(TableName=table, BackupName=name)["BackupDetails"]["BackupArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("CreateBackup retries exhausted")


def _new_key(ctx, kms) -> str:
    meta = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _retire_key(kms, kid))
    shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_KEY_ID}"
    assert re.fullmatch(shape, meta["Arn"]), "CreateKey returned an ARN not of the key ARN form"
    return meta["Arn"]


def _table_key(ddb, name: str):
    """``(TableStatus, SSE status, key ARN)`` of a table."""
    table = ddb.describe_table(TableName=name)["Table"]
    sse = table.get("SSEDescription", {})
    return table["TableStatus"], sse.get("Status"), sse.get("KMSMasterKeyArn")


def _backup_key(ddb, arn: str):
    """``(BackupStatus, key ARN)`` that DescribeBackup reports for the backup."""
    desc = ddb.describe_backup(BackupArn=arn)["BackupDescription"]
    sse = desc.get("SourceTableFeatureDetails", {}).get("SSEDescription", {})
    return desc["BackupDetails"]["BackupStatus"], sse.get("KMSMasterKeyArn")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An on-demand backup stays under the key its table used when it was taken after the table
    moves to another customer managed key, and restoring it yields that key and the backed-up item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html
    """
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")
    first_key = _new_key(ctx, kms)
    second_key = _new_key(ctx, kms)
    assert first_key != second_key, "two CreateKey calls returned the same key ARN"

    source = ctx.unique_name("sim2real-xsvc-bk-")
    ddb.create_table(
        TableName=source, Tags=[_TAG], BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": first_key},
    )
    ctx.on_cleanup(lambda n=source: _drop_table(ddb, n))
    state = _until(ctx, lambda: _table_key(ddb, source),
                   lambda s: s[:2] == ("ACTIVE", "ENABLED"), "the source table becoming ACTIVE")
    assert state[2] == first_key, "the new table reports a key other than the one it was created with"

    item = {"pk": {"S": "order-17"}, "total": {"N": "42"}}
    ddb.put_item(TableName=source, Item=item)

    backup_arn = _take_backup(ddb, source, f"{source}-b")
    ctx.on_cleanup(lambda a=backup_arn: _drop_backup(ddb, a))
    backup_shape = (
        rf"arn:[^:]+:dynamodb:{re.escape(ctx.region)}:{ctx.account}"
        rf":table/{re.escape(source)}/backup/[0-9]+-[0-9a-f]{{8}}"
    )
    assert re.fullmatch(backup_shape, backup_arn), (
        "CreateBackup returned a BackupArn not of the form table/<source>/backup/<id>"
    )
    taken = _until(ctx, lambda: _backup_key(ddb, backup_arn),
                   lambda b: b[0] == "AVAILABLE", "the backup becoming AVAILABLE")
    assert taken[1] == first_key, (
        f"the backup reports key ARN {'the second key' if taken[1] == second_key else taken[1]!r};"
        " expected the key the table used when it was taken"
    )

    ddb.update_table(
        TableName=source,
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": second_key},
    )
    _until(ctx, lambda: _table_key(ddb, source),
           lambda s: s == ("ACTIVE", "ENABLED", second_key), "the table switching to the second key")

    after = _backup_key(ddb, backup_arn)
    assert after == ("AVAILABLE", first_key), (
        f"after the table switched keys the backup reports status {after[0]!r} and "
        f"{'the second key' if after[1] == second_key else repr(after[1])}; "
        "expected AVAILABLE under the first key"
    )

    restored = ctx.unique_name("sim2real-xsvc-rs-")
    # Registered before the call: a restore that starts before an error still gets deleted.
    ctx.on_cleanup(lambda n=restored: _drop_table(ddb, n))
    ddb.restore_table_from_backup(TargetTableName=restored, BackupArn=backup_arn)
    done = _until(ctx, lambda: _table_key(ddb, restored),
                  lambda s: s[:2] == ("ACTIVE", "ENABLED"), "the restored table becoming ACTIVE")
    assert done[2] == first_key, (
        f"the restored table reports {'the second key' if done[2] == second_key else repr(done[2])};"
        " expected the key its backup was taken under"
    )
    back = ddb.get_item(TableName=restored, Key={"pk": item["pk"]}, ConsistentRead=True).get("Item")
    assert back == item, f"the restored table returned {back!r} for the backed-up item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
