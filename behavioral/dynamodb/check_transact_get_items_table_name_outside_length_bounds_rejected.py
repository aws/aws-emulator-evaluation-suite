"""transact-get-items-table-name-outside-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-get-items-table-name-outside-length-bounds-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the transaction was expected to be refused but returned {out!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _wait_active(ddb, name):
    deadline = time.monotonic() + 240
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE; last status {status!r}")
        time.sleep(2)


def _length_message(index, bound):
    """The refusal names the offending action by its zero-based index in TransactItems."""
    return (
        f"1 validation error detected: Value at 'TransactItems.{index}.member.Get.TableName' "
        f"failed to satisfy constraint: Member must have length {bound}"
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A TransactGetItems Get whose TableName is empty, over 1024 characters, or a plain name over
    255 refuses the whole read naming that action; a name or ARN within the bounds is served.
    """
    ddb = ctx.client("dynamodb")
    # Empty strings are refused by the SDK before sending; let the service answer them.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-txget-len-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_active(ddb, table)

    key = {"pk": {"S": "order-17"}}
    other = {"pk": {"S": "order-18"}}
    ddb.put_item(TableName=table, Item={**key, "qty": {"N": "4"}})
    ddb.put_item(TableName=table, Item={**other, "qty": {"N": "9"}})

    good = {"Get": {"TableName": table, "Key": key}}
    served = ddb.transact_get_items(TransactItems=[good])
    items = [r.get("Item") for r in served["Responses"]]
    assert items == [{**key, "qty": {"N": "4"}}], (
        f"the valid single-Get transaction returned {items!r}, expected the stored item"
    )

    over = "t" * 1025
    got = _refusal(lambda: ddb.transact_get_items(
        TransactItems=[good, {"Get": {"TableName": over, "Key": other}}]
    ))
    want = ("ValidationException", _length_message(1, "less than or equal to 1024"))
    assert got == want, f"a 1025-character TableName at position 2 gave {got!r}, expected {want!r}"

    # At 1024 characters the member bound holds, and a value that is not an ARN is then held
    # to the 255-character table-name bound, reported with the value and a one-based index.
    at_limit = "t" * 1024
    got = _refusal(lambda: ddb.transact_get_items(
        TransactItems=[good, {"Get": {"TableName": at_limit, "Key": other}}]
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{at_limit}' at "
        "'transactItems.2.member.get.tableName' failed to satisfy constraint: "
        "Member must have length less than or equal to 255",
    )
    assert got == want, f"a 1024-character TableName gave {got!r}, expected {want!r}"

    got = _refusal(lambda: raw.transact_get_items(
        TransactItems=[good, {"Get": {"TableName": "", "Key": other}}]
    ))
    want = ("ValidationException", _length_message(1, "greater than or equal to 1"))
    assert got == want, f"an empty TableName at position 2 gave {got!r}, expected {want!r}"

    # The table's own ARN is a TableName inside the bounds and addresses the same table.
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    served = ddb.transact_get_items(
        TransactItems=[good, {"Get": {"TableName": arn, "Key": other}}]
    )
    items = [r.get("Item") for r in served["Responses"]]
    assert items == [{**key, "qty": {"N": "4"}}, {**other, "qty": {"N": "9"}}], (
        f"the name and ARN Gets returned {items!r}, expected both stored items in request order"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored == {**key, "qty": {"N": "4"}}, f"the item read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
