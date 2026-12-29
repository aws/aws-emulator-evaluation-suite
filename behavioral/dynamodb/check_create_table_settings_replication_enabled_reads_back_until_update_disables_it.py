"""create-table-settings-replication-enabled-reads-back-until-update-disables-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-settings-replication-enabled-reads-back-until-update-disables-it"
GROUP = "global-tables"
SERVICES = ["dynamodb"]

_SCHEMA = {
    "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
    "BillingMode": "PAY_PER_REQUEST",
}
_UNSET = "<not reported>"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _remove_table(ddb, name):
    """Wait out CREATING or UPDATING, delete the table, then wait until it is gone."""

    def undo() -> None:
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            try:
                status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status in ("ACTIVE", "DELETING"):
                break
            time.sleep(2)
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    return undo


def _settle(ddb, name, budget_s):
    """DescribeTable until the table is ACTIVE; returns that description."""
    deadline = time.monotonic() + budget_s
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE":
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table stayed {table['TableStatus']!r} for {budget_s:.0f}s, never ACTIVE"
            )
        time.sleep(2)


def _mode_becomes(ddb, name, want, budget_s):
    """Poll DescribeTable until the ACTIVE table reports ``want`` as its settings mode."""
    deadline = time.monotonic() + budget_s
    while True:
        table = _settle(ddb, name, budget_s)
        seen = table.get("GlobalTableSettingsReplicationMode", _UNSET)
        if seen == want:
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribeTable reported settings replication {seen!r}, expected {want!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table created with settings replication ENABLED reports ENABLED once ACTIVE, still serves
    items, and drops the mode after UpdateTable DISABLED; a table created without it reports none.
    """
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, (left - 120.0) / 4))
    tag = [{"Key": "sim2real", "Value": CHECK}]

    plain = ctx.unique_name("sim2real-ddb-gtsr-plain-")
    ddb.create_table(TableName=plain, Tags=tag, **_SCHEMA)
    ctx.on_cleanup(_remove_table(ddb, plain))

    synced = ctx.unique_name("sim2real-ddb-gtsr-on-")
    created = ddb.create_table(
        TableName=synced, GlobalTableSettingsReplicationMode="ENABLED", Tags=tag, **_SCHEMA
    )
    ctx.on_cleanup(_remove_table(ddb, synced))
    echoed = created["TableDescription"].get("GlobalTableSettingsReplicationMode", _UNSET)
    assert echoed == "ENABLED", f"CreateTable answered settings replication {echoed!r}, expected 'ENABLED'"

    control = _settle(ddb, plain, budget)
    unset = control.get("GlobalTableSettingsReplicationMode", _UNSET)
    assert unset == _UNSET, (
        f"a table created without the mode reported settings replication {unset!r}, expected none"
    )

    table = _mode_becomes(ddb, synced, "ENABLED", budget)
    assert table["TableName"] == synced, f"DescribeTable named {table['TableName']!r}, not {synced!r}"
    assert "Replicas" not in table, f"a single-Region table listed replicas {table['Replicas']!r}"
    assert re.fullmatch(_UUID, table.get("TableId", "")), (
        f"DescribeTable reported a TableId of {len(table.get('TableId', ''))} characters, not a UUID"
    )

    item = {"id": {"S": "row-1"}, "note": {"S": "kept"}}
    ddb.put_item(TableName=synced, Item=item)
    got = ddb.get_item(TableName=synced, Key={"id": {"S": "row-1"}}, ConsistentRead=True).get("Item")
    assert got == item, f"GetItem on the settings-replicated table returned {got!r}, expected {item!r}"

    ddb.update_table(TableName=synced, GlobalTableSettingsReplicationMode="DISABLED")
    _mode_becomes(ddb, synced, _UNSET, budget)

    ddb.update_table(TableName=synced, GlobalTableSettingsReplicationMode="ENABLED")
    again = _mode_becomes(ddb, synced, "ENABLED", budget)
    assert again["TableId"] == table["TableId"], "re-enabling settings replication replaced the table"
    kept = ddb.get_item(TableName=synced, Key={"id": {"S": "row-1"}}, ConsistentRead=True).get("Item")
    assert kept == item, f"after the mode changes GetItem returned {kept!r}, expected {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
