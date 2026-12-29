"""update-table-on-demand-ceiling-below-minus-one-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-on-demand-ceiling-below-minus-one-rejected"
GROUP = "capacity"
SERVICES = ["dynamodb"]

_START = 7
_OUT_OF_RANGE = (
    "One or more parameter values were invalid: Requested MaxWriteRequestUnits for "
    "OnDemandThroughput for table is outside of valid range"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call was accepted, expected a refusal")


def _settled(ddb, table: str, ctx) -> dict:
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        t = ddb.describe_table(TableName=table)["Table"]
        if t["TableStatus"] == "ACTIVE":
            return t
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {t['TableStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _write_ceiling(t: dict):
    return t.get("OnDemandThroughput", {}).get("MaxWriteRequestUnits")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTable refuses an on-demand write ceiling of -2 or 0 with ValidationException, since only
    -1 removes a ceiling and other values must be at least 1; the stored ceiling is unchanged after
    each, and the neighbours -1 and 1 are each accepted and read back.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_OnDemandThroughput.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-odneg-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        OnDemandThroughput={"MaxWriteRequestUnits": _START},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    start = _write_ceiling(_settled(ddb, table, ctx))
    assert start == _START, f"the new table reports a write ceiling of {start!r}, expected {_START}"

    for bad in (-2, 0):
        got = _refusal(lambda bad=bad: ddb.update_table(
            TableName=table, OnDemandThroughput={"MaxWriteRequestUnits": bad}))
        assert got == ("ValidationException", _OUT_OF_RANGE), (
            f"a ceiling of {bad} was refused with {got!r}"
        )
        kept = _write_ceiling(_settled(ddb, table, ctx))
        assert kept == _START, f"after the refused update to {bad} the write ceiling reads {kept!r}"

    ddb.update_table(TableName=table, OnDemandThroughput={"MaxWriteRequestUnits": -1})
    cleared = _write_ceiling(_settled(ddb, table, ctx))
    assert cleared == -1, f"after setting -1 the write ceiling reads {cleared!r}, expected -1"

    ddb.update_table(TableName=table, OnDemandThroughput={"MaxWriteRequestUnits": 1})
    lowest = _write_ceiling(_settled(ddb, table, ctx))
    assert lowest == 1, f"after setting 1 the write ceiling reads {lowest!r}, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
