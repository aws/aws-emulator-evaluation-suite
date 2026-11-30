"""transact-put-map-key-over-65535-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-put-map-key-over-65535-chars-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]

_MAX_NAME = 65535


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the transaction was accepted: {answer!r}")


def _drop_table(ddb, table):
    """Delete ``table`` and wait until it is gone; a table already gone is fine."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _put(table, pk, doc):
    return {"Put": {"TableName": table, "Item": {"pk": {"S": pk}, "doc": {"M": doc}}}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems Put whose map value holds a key of 65535 characters commits, and one
    of 65536 refuses the whole transaction, so its other, valid Put writes nothing either.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-mapkey-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    at_limit = "k" * _MAX_NAME
    ddb.transact_write_items(TransactItems=[_put(table, "at-limit", {at_limit: {"S": "fits"}})])
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "at-limit"}}, ConsistentRead=True)
    doc = stored.get("Item", {}).get("doc", {}).get("M", {})
    assert list(doc) == [at_limit], (
        f"the map read back holds keys of lengths {[len(k) for k in doc]!r}, expected [{_MAX_NAME}]"
    )
    assert doc[at_limit] == {"S": "fits"}, f"the map value read back is {doc[at_limit]!r}"

    over = "k" * (_MAX_NAME + 1)
    code, message = _refusal(
        lambda: ddb.transact_write_items(
            TransactItems=[
                _put(table, "companion", {"small": {"S": "valid"}}),
                _put(table, "over-limit", {over: {"S": "too long"}}),
            ]
        )
    )
    assert (code, message) == (
        "ValidationException", "Attribute name is too large, must be less than 65536 bytes"
    ), (
        f"a 65536-character map key gave {code!r} / {message[:400]!r} (len {len(message)})"
    )

    for pk in ("companion", "over-limit"):
        left = ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True)
        assert "Item" not in left, f"the refused transaction still wrote item {pk!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
