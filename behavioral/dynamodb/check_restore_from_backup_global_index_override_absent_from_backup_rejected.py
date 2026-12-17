"""restore-from-backup-global-index-override-absent-from-backup-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-from-backup-global-index-override-absent-from-backup-rejected"
GROUP = "backup-restore"
SERVICES = ["dynamodb"]

_BUDGET_S = 1200
_NEW_INDEX = [{
    "IndexName": "by-spine",
    "KeySchema": [{"AttributeName": "sk", "KeyType": "HASH"}],
    "Projection": {"ProjectionType": "KEYS_ONLY"},
}]
_MESSAGE = (
    "Invalid Request: Index by-spine does not match a secondary index that existed in the source "
    "table and cannot be created during the restore operation"
)
_ABSENT = re.compile(r"Requested resource not found: Table: sim2real-gsix-dst-\S+ not found")


def _remaining(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 30.0))


def _poll(ctx, read, done, what: str, cap: float):
    """Read until ``done`` holds, backing off from 1 s, within the check's remaining time."""
    deadline = time.monotonic() + _remaining(ctx, cap)
    delay = 1.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {seen!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _table_state(ddb, name: str):
    try:
        return ddb.describe_table(TableName=name)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_table(ctx, ddb, name: str) -> None:
    """Delete the table after any restore into it settles, then wait for it to be gone."""
    _poll(ctx, lambda: _table_state(ddb, name), lambda s: s != "CREATING", f"{name} out of CREATING", 900)
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, lambda: _table_state(ddb, name), lambda s: s is None, f"{name} gone", 300)


def _remove_backup(ddb, arn: str) -> None:
    try:
        ddb.delete_backup(BackupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; acceptance fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {reply!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A restore cannot add an index: a GlobalSecondaryIndexOverride naming an index the backed-up
    table never had is refused and creates no table, while the same restore with an empty
    override succeeds and serves the backed-up item.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Restore.Tutorial.html
    """
    ddb = ctx.client("dynamodb")
    source = ctx.unique_name("sim2real-gsix-src-")
    target = ctx.unique_name("sim2real-gsix-dst-")

    ddb.create_table(
        TableName=source,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ctx, ddb, source))
    _poll(ctx, lambda: _table_state(ddb, source), lambda s: s == "ACTIVE", "source ACTIVE", 300)

    item = {"pk": {"S": "shelf"}, "sk": {"S": "spine-7"}, "title": {"S": "atlas"}}
    ddb.put_item(TableName=source, Item=item)

    arn = None
    for attempt in range(8):
        try:
            arn = ddb.create_backup(
                TableName=source, BackupName=ctx.unique_name("sim2real-gsix-bk-")
            )["BackupDetails"]["BackupArn"]
            break
        except ClientError as exc:
            # A table this new may still be enabling continuous backups.
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    assert arn is not None, "CreateBackup was never accepted"
    ctx.on_cleanup(lambda: _remove_backup(ddb, arn))
    _poll(
        ctx,
        lambda: ddb.describe_backup(BackupArn=arn)["BackupDescription"]["BackupDetails"]["BackupStatus"],
        lambda s: s == "AVAILABLE", "backup AVAILABLE", 600,
    )

    # Registered before the refused call, so a target that wrongly starts the restore is cleaned up.
    ctx.on_cleanup(lambda: _remove_table(ctx, ddb, target))
    got = _refused(lambda: ddb.restore_table_from_backup(
        TargetTableName=target, BackupArn=arn, GlobalSecondaryIndexOverride=_NEW_INDEX,
    ))
    assert got == ("ValidationException", _MESSAGE), f"an override adding an index answered {got!r}"

    absent = _refused(lambda: ddb.describe_table(TableName=target))
    assert absent[0] == "ResourceNotFoundException" and _ABSENT.fullmatch(absent[1]), (
        f"after the refused restore DescribeTable answered {absent!r}"
    )

    ddb.restore_table_from_backup(TargetTableName=target, BackupArn=arn, GlobalSecondaryIndexOverride=[])
    _poll(ctx, lambda: _table_state(ddb, target), lambda s: s == "ACTIVE", "restored table ACTIVE", _BUDGET_S)

    restored = ddb.describe_table(TableName=target)["Table"]
    assert "GlobalSecondaryIndexes" not in restored, (
        f"the restored table lists global indexes {restored.get('GlobalSecondaryIndexes')!r}"
    )
    stored = ddb.get_item(
        TableName=target, Key={"pk": item["pk"], "sk": item["sk"]}, ConsistentRead=True
    ).get("Item")
    assert stored == item, f"the restored table holds {stored!r} under the backed-up key, expected {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
