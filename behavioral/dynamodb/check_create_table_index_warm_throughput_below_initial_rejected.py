"""create-table-index-warm-throughput-below-initial-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-index-warm-throughput-below-initial-rejected"
GROUP = "table_lifecycle"
SERVICES = ["dynamodb"]

_GUIDE = ("https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/"
          "on-demand-capacity-mode.html#on-demand-capacity-mode-initial")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _table_request(name: str, index: str, warm: dict | None) -> dict:
    gsi = {
        "IndexName": index,
        "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
        "Projection": {"ProjectionType": "KEYS_ONLY"},
    }
    if warm is not None:
        gsi["WarmThroughput"] = warm
    return {
        "TableName": name,
        "AttributeDefinitions": [
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        "KeySchema": [{"AttributeName": "sku", "KeyType": "HASH"}],
        "GlobalSecondaryIndexes": [gsi],
        "BillingMode": "PAY_PER_REQUEST",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _index_when_active(ddb, table: str, index: str, budget_s: float) -> dict:
    """The index description once IndexStatus is ACTIVE; raises when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        indexes = ddb.describe_table(TableName=table)["Table"].get("GlobalSecondaryIndexes", [])
        found = [g for g in indexes if g["IndexName"] == index]
        if found and found[0]["IndexStatus"] == "ACTIVE":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"index {index!r} not ACTIVE within {budget_s}s: {found!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable on demand refuses a global secondary index WarmThroughput one read or one write
    unit below the initial rate an on-demand index reports, and creates no table for either.
    """
    ddb = ctx.client("dynamodb")
    index = "by-region"

    # Positive control: the same table without an index WarmThroughput is created, and its index
    # reports the on-demand initial rate the refused requests are built from.
    control_name = ctx.unique_name("sim2real-gsiwarm-ok-")
    ddb.create_table(**_table_request(control_name, index, None))
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=control_name),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=control_name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 30.0))
    gsi = _index_when_active(ddb, control_name, index, budget)
    warm = gsi.get("WarmThroughput", {})
    initial_read = warm.get("ReadUnitsPerSecond")
    initial_write = warm.get("WriteUnitsPerSecond")
    for label, value in (("read", initial_read), ("write", initial_write)):
        assert isinstance(value, int) and value > 1, (
            f"the control index reports {label} warm throughput {value!r}; expected an integer "
            f"above one in {warm!r}"
        )

    cases = (
        ("ReadUnitsPerSecond", initial_read - 1, initial_write, "sim2real-gsiwarm-r-"),
        ("WriteUnitsPerSecond", initial_read, initial_write - 1, "sim2real-gsiwarm-w-"),
    )
    for member, read, write, prefix in cases:
        refused_name = ctx.unique_name(prefix)
        request = _table_request(refused_name, index, {
            "ReadUnitsPerSecond": read, "WriteUnitsPerSecond": write,
        })
        # Registered first: a create that is wrongly accepted still leaves a table to delete.
        ctx.on_cleanup(_teardown(lambda name=refused_name: ddb.delete_table(TableName=name),
                                 "ResourceNotFoundException"))
        got = _refusal(lambda req=request: ddb.create_table(**req))
        expected = (
            "ValidationException",
            f"One or more parameter values were invalid: Requested {member} for "
            f"WarmThroughput for index {index} is lower than initial throughput for OnDemand. "
            f"See: {_GUIDE}",
        )
        assert got == expected, (
            f"an index WarmThroughput {member} one below the initial rate answered {got!r}"
        )

        missing = _refusal(lambda name=refused_name: ddb.describe_table(TableName=name))
        assert missing == (
            "ResourceNotFoundException",
            f"Requested resource not found: Table: {refused_name} not found",
        ), f"after the refused {member} create DescribeTable answered {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
