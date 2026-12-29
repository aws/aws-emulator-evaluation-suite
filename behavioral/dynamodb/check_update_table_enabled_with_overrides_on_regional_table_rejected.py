"""update-table-enabled-with-overrides-on-regional-table-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-enabled-with-overrides-on-regional-table-rejected"
GROUP = "global-tables"
SERVICES = ["dynamodb"]

_SCHEMA = {
    "AttributeDefinitions": [{"AttributeName": "sku", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
    "BillingMode": "PAY_PER_REQUEST",
}
_NONE = "<not reported>"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but it answered {answer!r}")


def _cleanup_table(ddb, name):
    """Wait for the table to leave CREATING or UPDATING, delete it and wait until it is gone."""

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


def _when_active(ddb, name, want, budget_s):
    """Poll DescribeTable until the table is ACTIVE and reports settings mode ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        mode = table.get("GlobalTableSettingsReplicationMode", _NONE)
        if table["TableStatus"] == "ACTIVE" and mode == want:
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table is {table['TableStatus']!r} with settings mode {mode!r}; "
                f"expected ACTIVE with {want!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses settings replication ENABLED_WITH_OVERRIDES on a single-Region table
    with ValidationException and leaves its mode unset, while ENABLED on the same table applies.
    """
    ddb = ctx.client("dynamodb")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, (left - 120.0) / 3))

    name = ctx.unique_name("sim2real-ddb-gtsr-ewo-")
    ddb.create_table(TableName=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **_SCHEMA)
    ctx.on_cleanup(_cleanup_table(ddb, name))
    before = _when_active(ddb, name, _NONE, budget)
    assert re.fullmatch(_UUID, before.get("TableId", "")), (
        f"DescribeTable reported a TableId of {len(before.get('TableId', ''))} characters, not a UUID"
    )

    mode = "ENABLED_WITH_OVERRIDES"
    got = _refusal(lambda: ddb.update_table(TableName=name, GlobalTableSettingsReplicationMode=mode))
    want = (
        "ValidationException",
        f"Value '{mode}'  at 'GlobalTableSettingsReplicationMode' failed to satisfy constraint: "
        "Only ENABLED and DISABLED settings replication are supported for a Regional Table.",
    )
    assert got == want, f"UpdateTable with {mode!r} answered {got!r}, expected {want!r}"

    after = _when_active(ddb, name, _NONE, budget)
    assert after["TableId"] == before["TableId"], "the refused update replaced the table"
    assert "Replicas" not in after, f"the refused update left replicas {after['Replicas']!r}"

    ok = ddb.update_table(TableName=name, GlobalTableSettingsReplicationMode="ENABLED")
    answered = ok["TableDescription"].get("GlobalTableSettingsReplicationMode", _NONE)
    assert answered == "ENABLED", f"UpdateTable with ENABLED answered mode {answered!r}"
    applied = _when_active(ddb, name, "ENABLED", budget)
    assert applied["TableId"] == before["TableId"], "applying ENABLED replaced the table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
