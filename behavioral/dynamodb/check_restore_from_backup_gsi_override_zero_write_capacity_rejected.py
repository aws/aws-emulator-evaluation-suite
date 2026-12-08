"""restore-from-backup-gsi-override-zero-write-capacity-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'restore-from-backup-gsi-override-zero-write-capacity-rejected'
GROUP = 'backup-restore'
SERVICES = ['dynamodb']

_INDEX = "by_owner"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the restore was accepted but must be refused; it returned {sorted(out)!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _drop_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _wait(ctx, what: str, probe, budget_s: float) -> object:
    """Poll ``probe()`` until it returns something truthy, within ``budget_s`` and the check's time."""
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 90, 30))
    pause = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within its wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _create_backup(ddb, table: str) -> str:
    """CreateBackup, retried while a new table's backups are still being enabled."""
    for attempt in range(8):
        try:
            return ddb.create_backup(TableName=table, BackupName=f"{table}-bk")["BackupDetails"]["BackupArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
        time.sleep(min(5 * 2 ** attempt, 60))
    raise AssertionError("unreachable")


def _table_and_index_active(ddb, name: str) -> dict | None:
    table = ddb.describe_table(TableName=name)["Table"]
    indexes = table.get("GlobalSecondaryIndexes", [])
    if table["TableStatus"] == "ACTIVE" and all(i["IndexStatus"] == "ACTIVE" for i in indexes):
        return table
    return None


_FLOOR = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}


def _gsi_override(write_units: int) -> list[dict]:
    return [{
        "IndexName": _INDEX,
        "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
        "Projection": {"ProjectionType": "ALL"},
        "ProvisionedThroughput": {"ReadCapacityUnits": 1, "WriteCapacityUnits": write_units},
    }]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A provisioned restore of an on-demand backup whose GSI override asks for 0 write capacity units
    is refused and creates no table; the same restore at the 1-unit floor yields a provisioned table
    whose index holds the overridden capacity and serves the backed-up item.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    source = ctx.unique_name("sim2real-ddb-rsgsi-src-")
    zero_target = ctx.unique_name("sim2real-ddb-rsgsi-zero-")
    floor_target = ctx.unique_name("sim2real-ddb-rsgsi-one-")

    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "owner", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=source: _drop_table(ddb, t))
    _wait(ctx, f"table {source} becoming ACTIVE", lambda: _table_and_index_active(ddb, source), 300)

    item = {"pk": {"S": "order-17"}, "owner": {"S": "maria"}, "total": {"N": "42"}}
    ddb.put_item(TableName=source, Item=item)

    backup_arn = _create_backup(ddb, source)
    ctx.on_cleanup(lambda a=backup_arn: _drop_backup(ddb, a))
    _wait(
        ctx, "the backup becoming AVAILABLE",
        lambda: ddb.describe_backup(BackupArn=backup_arn)["BackupDescription"]["BackupDetails"]["BackupStatus"]
        == "AVAILABLE",
        600,
    )
    # The backup outlives its table; dropping the source here keeps the teardown short.
    _drop_table(ddb, source)

    ctx.on_cleanup(lambda t=zero_target: _drop_table(ddb, t))
    got = _refused(lambda: unchecked.restore_table_from_backup(
        TargetTableName=zero_target, BackupArn=backup_arn,
        BillingModeOverride="PROVISIONED", ProvisionedThroughputOverride=_FLOOR,
        GlobalSecondaryIndexOverride=_gsi_override(0),
    ))
    want = ("ValidationException", (
        "1 validation error detected: Value '0' at "
        "'globalSecondaryIndexOverride.1.member.provisionedThroughput.writeCapacityUnits' "
        "failed to satisfy constraint: Member must have value greater than or equal to 1"
    ))
    assert got == want, f"a GSI override with 0 write capacity units gave {got!r}, expected {want!r}"
    absent = _refused(lambda: ddb.describe_table(TableName=zero_target))
    assert absent == ("ResourceNotFoundException", f"Requested resource not found: Table: {zero_target} not found"), (
        f"the refused restore left a table behind: describing it gave {absent!r}"
    )

    ctx.on_cleanup(lambda t=floor_target: _drop_table(ddb, t))
    ddb.restore_table_from_backup(
        TargetTableName=floor_target, BackupArn=backup_arn,
        BillingModeOverride="PROVISIONED", ProvisionedThroughputOverride=_FLOOR,
        GlobalSecondaryIndexOverride=_gsi_override(1),
    )
    restored = _wait(
        ctx, f"restored table {floor_target} becoming ACTIVE",
        lambda: _table_and_index_active(ddb, floor_target), 1500,
    )
    mode = restored.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED")
    assert mode == "PROVISIONED", f"the restored table bills as {mode!r}, expected the overridden PROVISIONED"
    throughput = {
        i["IndexName"]: (i["ProvisionedThroughput"]["ReadCapacityUnits"], i["ProvisionedThroughput"]["WriteCapacityUnits"])
        for i in restored.get("GlobalSecondaryIndexes", [])
    }
    assert throughput == {_INDEX: (1, 1)}, f"restored index capacity (read, write) is {throughput!r}"

    stored = ddb.get_item(TableName=floor_target, Key={"pk": item["pk"]}, ConsistentRead=True).get("Item")
    assert stored == item, f"the restored table holds {stored!r} under the backed-up key, expected {item!r}"

    via_index = _wait(
        ctx, "the backed-up item appearing in the restored index",
        lambda: ddb.query(
            TableName=floor_target, IndexName=_INDEX,
            KeyConditionExpression="#o = :o",
            ExpressionAttributeNames={"#o": "owner"},
            ExpressionAttributeValues={":o": item["owner"]},
        )["Items"],
        120,
    )
    assert via_index == [item], f"querying the restored index for the owner returned {via_index!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
