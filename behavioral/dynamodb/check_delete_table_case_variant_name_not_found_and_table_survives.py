"""delete-table-case-variant-name-not-found-and-table-survives."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-table-case-variant-name-not-found-and-table-survives"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_and_wait(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    _gone(ddb, name)


def _gone(ddb, name: str) -> None:
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _not_found(fn, name: str):
    """(code, message) of the ClientError ``fn`` raises, ``name`` in the message read as <table>;
    a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message") or ""
        return exc.response["Error"]["Code"], message.replace(name, "<table>")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _status(ddb, name: str, want: str, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == want:
            return table
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached {want}; last status {table['TableStatus']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteTable matches the name case-sensitively: a name differing only in case is not found,
    and the real table stays ACTIVE with its item until DeleteTable names it exactly.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    base = ctx.unique_name("sim2real-del-case-")
    real, variant = f"{base}-ledger", f"{base}-LEDGER"
    ddb.create_table(
        TableName=real,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(ddb, real), "ResourceNotFoundException"))
    created = _status(ddb, real, "ACTIVE")
    item = {"pk": {"S": "entry"}, "amount": {"N": "42"}}
    ddb.put_item(TableName=real, Item=item)

    got = _not_found(lambda: ddb.delete_table(TableName=variant), variant)
    want = ("ResourceNotFoundException", "Requested resource not found: Table: <table> not found")
    assert got == want, f"DeleteTable on the case variant gave {got!r}, expected {want!r}"

    survivor = _status(ddb, real, "ACTIVE")
    assert survivor["TableId"] == created["TableId"], (
        "the real table's TableId changed after the case-variant DeleteTable"
    )
    kept = ddb.get_item(TableName=real, Key={"pk": {"S": "entry"}}, ConsistentRead=True).get("Item")
    assert kept == item, f"the real table's item reads {kept!r} after the case-variant delete, expected {item!r}"

    # The exact name deletes the table.
    deleted = ddb.delete_table(TableName=real)["TableDescription"]
    assert deleted["TableName"] == real, f"DeleteTable described {deleted['TableName']!r}, expected the real name"
    _gone(ddb, real)
    after = _not_found(lambda: ddb.describe_table(TableName=real), real)
    want_after = ("ResourceNotFoundException", "Requested resource not found: Table: <table> not found")
    assert after == want_after, f"DescribeTable after the exact-name delete gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
