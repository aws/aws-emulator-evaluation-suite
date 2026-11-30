"""transact-put-condition-value-map-key-length-bound-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-put-condition-value-map-key-length-bound-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

_LONGEST_KEY = 65535


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _refused(fn):
    """(code, message, response) of the ClientError ``fn`` raises; an accepted call fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response
    raise AssertionError(f"the transaction was expected to be refused but committed: {answer!r}")


def _wait_status(ddb, ctx, table, gone):
    """Poll DescribeTable until ``table`` is ACTIVE, or not found when ``gone``."""
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 20.0))
    while True:
        try:
            status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        except ClientError as exc:
            if gone and exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not gone and status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {table!r} still {status!r} at the deadline")
        time.sleep(2)


def _remove_table(ddb, ctx, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_status(ddb, ctx, table, gone=True)


def _guarded_put(table, pk, label, version, expected_doc):
    """A Put that replaces ``pk`` only while its ``doc`` map equals ``expected_doc``."""
    return {
        "Put": {
            "TableName": table,
            "Item": {"pk": {"S": pk}, "label": {"S": label}, "version": {"N": str(version)}},
            "ConditionExpression": "#d = :expected",
            "ExpressionAttributeNames": {"#d": "doc"},
            "ExpressionAttributeValues": {":expected": {"M": expected_doc}},
        }
    }


def _read(ddb, table, pk):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A condition value whose map holds a 65535-character key is compared and can commit the Put;
    one with a 65536-character key refuses the whole transaction, so no member writes.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-eavkey-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, ctx, table))
    _wait_status(ddb, ctx, table, gone=False)

    widest = "w" * _LONGEST_KEY
    ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "target"}, "doc": {"M": {widest: {"S": "alpha"}}}, "version": {"N": "1"}},
    )

    # A value differing only in the map entry's content fails the condition, so the key is read.
    code, message, response = _refused(
        lambda: ddb.transact_write_items(
            TransactItems=[_guarded_put(table, "target", "mismatch", 2, {widest: {"S": "beta"}})]
        )
    )
    reasons = [r.get("Code") for r in response.get("CancellationReasons", [])]
    assert (code, reasons) == ("TransactionCanceledException", ["ConditionalCheckFailed"]), (
        f"a non-matching 65535-character-key value gave {code!r} with reasons {reasons!r}: "
        f"{message[:300]!r}"
    )

    ddb.transact_write_items(
        TransactItems=[_guarded_put(table, "target", "matched", 2, {widest: {"S": "alpha"}})]
    )
    item = _read(ddb, table, "target")
    assert item is not None, "the item vanished after a committed guarded Put"
    assert (item.get("label"), item.get("version"), "doc" in item) == (
        {"S": "matched"}, {"N": "2"}, False
    ), f"after the matching guarded Put the item is {sorted(item)!r} label={item.get('label')!r}"

    over = "w" * (_LONGEST_KEY + 1)
    code, message, _ = _refused(
        lambda: ddb.transact_write_items(
            TransactItems=[
                {"Put": {"TableName": table, "Item": {"pk": {"S": "bystander"}}}},
                _guarded_put(table, "target", "too-wide", 3, {over: {"S": "alpha"}}),
            ]
        )
    )
    assert (code, message) == (
        "ValidationException", "Attribute name is too large, must be less than 65536 bytes"
    ), f"a 65536-character key in a condition value gave {code!r}: {message[:300]!r}"

    assert _read(ddb, table, "bystander") is None, "the refused transaction still wrote its other Put"
    after = _read(ddb, table, "target")
    assert after is not None and (after.get("label"), after.get("version")) == (
        {"S": "matched"}, {"N": "2"}
    ), f"the refused transaction changed the guarded item: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
