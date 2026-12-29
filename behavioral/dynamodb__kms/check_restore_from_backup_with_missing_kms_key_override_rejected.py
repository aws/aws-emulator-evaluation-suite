"""restore-from-backup-with-missing-kms-key-override-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-backup-with-missing-kms-key-override-rejected"
GROUP = "encryption"
SERVICES = ["dynamodb", "kms"]

# Upper bound on the backup and restore waits; each is also capped by the runner's time left.
_BUDGET_S = 1200.0
_TAG = {"Key": "sim2real", "Value": CHECK}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _poll(ctx, read, done, what: str):
    """Read until ``done(value)`` holds, backing off to 10 s; raise with the last value on timeout."""
    deadline = time.monotonic() + _cap(ctx, _BUDGET_S)
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _schedule_key_deletion(kms, key_id: str) -> None:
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


def _delete_table(ddb, name: str) -> None:
    """Delete and wait for the table to disappear before anything it depends on goes."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _delete_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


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


def _status(ddb, name: str):
    """``(TableStatus, SSE status, SSE type, key ARN)`` of a table."""
    table = ddb.describe_table(TableName=name)["Table"]
    sse = table.get("SSEDescription", {})
    return table["TableStatus"], sse.get("Status"), sse.get("SSEType"), sse.get("KMSMasterKeyArn")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """RestoreTableFromBackup refuses an SSE override naming a KMS key that does not exist and
    creates no table, while the same restore naming an existing key restores the data under it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_RestoreTableFromBackup.html
    """
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")

    real = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=real["KeyId"]: _schedule_key_deletion(kms, kid))
    region = re.escape(ctx.region)
    key_shape = rf"arn:[^:]+:kms:{region}:{ctx.account}:key/{_UUID.pattern}"
    assert re.fullmatch(key_shape, real["Arn"]), "CreateKey returned an ARN not of the key ARN form"

    source = ctx.unique_name("sim2real-xsvc-src-")
    created = ddb.create_table(
        TableName=source, Tags=[_TAG], BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
    )["TableDescription"]
    ctx.on_cleanup(lambda n=source: _delete_table(ddb, n))
    table_arn = re.fullmatch(
        rf"arn:([^:]+):dynamodb:{region}:{ctx.account}:table/{re.escape(source)}",
        created["TableArn"],
    )
    assert table_arn, "CreateTable returned a TableArn not of the form table/<name>"
    _poll(ctx, lambda: _status(ddb, source)[0], lambda s: s == "ACTIVE", "the source table")

    row = {"id": {"S": "invoice-3"}, "amount": {"N": "250"}}
    ddb.put_item(TableName=source, Item=row)
    backup = _take_backup(ddb, source, f"{source}-bk")
    ctx.on_cleanup(lambda a=backup: _delete_backup(ddb, a))
    backup_shape = (
        rf"arn:[^:]+:dynamodb:{region}:{ctx.account}"
        rf":table/{re.escape(source)}/backup/[0-9]+-[0-9a-f]{{8}}"
    )
    assert re.fullmatch(backup_shape, backup), (
        "CreateBackup returned a BackupArn not of the form table/<source>/backup/<id>"
    )
    _poll(ctx,
          lambda: ddb.describe_backup(BackupArn=backup)["BackupDescription"]["BackupDetails"]["BackupStatus"],
          lambda s: s == "AVAILABLE", "the backup to become AVAILABLE")

    partition = table_arn.group(1)
    missing = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    refused = ctx.unique_name("sim2real-xsvc-bad-")
    # Registered before the call: a restore accepted against expectation is still deleted.
    ctx.on_cleanup(lambda n=refused: _delete_table(ddb, n))
    code, msg = _refusal(lambda: ddb.restore_table_from_backup(
        TargetTableName=refused, BackupArn=backup,
        SSESpecificationOverride={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": missing},
    ))
    # The KMS lookup's request id sits between a fixed head and tail.
    head = (
        "KMS validation error: com.amazonaws.services.kms.model.NotFoundException: "
        f"Key '{missing}' does not exist (Service: AWSKMS; Status Code: 400; "
        "Error Code: NotFoundException; Request ID: "
    )
    tail = "; Proxy: null)"
    assert code == "ValidationException" and msg.startswith(head) and msg.endswith(tail), (
        f"restoring with a missing key override answered {code!r}: {msg!r}"
    )
    request_id = msg[len(head):-len(tail)]
    assert _UUID.fullmatch(request_id), f"the KMS request id in the message is {request_id!r}"
    gone = _refusal(lambda: ddb.describe_table(TableName=refused))
    assert gone == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found"
    ), f"the refused restore left a table behind; DescribeTable answered {gone!r}"

    restored = ctx.unique_name("sim2real-xsvc-ok-")
    ctx.on_cleanup(lambda n=restored: _delete_table(ddb, n))
    ddb.restore_table_from_backup(
        TargetTableName=restored, BackupArn=backup,
        SSESpecificationOverride={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": real["Arn"]},
    )
    final = _poll(ctx, lambda: _status(ddb, restored),
                  lambda s: s[:2] == ("ACTIVE", "ENABLED"), "the control restore")
    assert final[2:] == ("KMS", real["Arn"]), (
        f"the control restore reports SSE type {final[2]!r}, key matches created: "
        f"{final[3] == real['Arn']}"
    )
    got = ddb.get_item(TableName=restored, Key={"id": row["id"]}, ConsistentRead=True).get("Item")
    assert got == row, f"the control restore returned {got!r} for the backed-up item"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
