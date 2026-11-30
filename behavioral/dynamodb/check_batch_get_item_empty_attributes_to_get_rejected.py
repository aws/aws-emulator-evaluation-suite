"""batch-get-item-empty-attributes-to-get-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-item-empty-attributes-to-get-rejected"
GROUP = "batch-read-validation"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete ``name`` and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchGetItem projects a one-name AttributesToGet list per table but refuses an empty one,
    so a projected batch read either names at least one attribute or is not served.
    """
    ddb = ctx.client("dynamodb")
    unchecked = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-bgi-atg-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _drop_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    stored = {"pk": {"S": "row-1"}, "colour": {"S": "teal"}, "size": {"N": "7"}}
    ddb.put_item(TableName=table, Item=stored)

    # The legal neighbour: one attribute name returns only that attribute, no key added.
    deadline = time.monotonic() + 60
    while True:
        got = ddb.batch_get_item(RequestItems={table: {
            "Keys": [{"pk": {"S": "row-1"}}],
            "AttributesToGet": ["colour"],
            "ConsistentRead": True,
        }})
        if not got.get("UnprocessedKeys"):
            break
        assert time.monotonic() < deadline, (
            f"the key stayed unprocessed for 60 s: {got['UnprocessedKeys']!r}"
        )
        time.sleep(2)
    rows = got["Responses"][table]
    assert rows == [{"colour": {"S": "teal"}}], (
        f"AttributesToGet ['colour'] returned {rows!r}, expected only the colour attribute"
    )

    got = _refusal(lambda: unchecked.batch_get_item(RequestItems={table: {
        "Keys": [{"pk": {"S": "row-1"}}],
        "AttributesToGet": [],
        "ConsistentRead": True,
    }}))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at "
        f"'RequestItems.{table}.member.AttributesToGet' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    )
    assert got == expected, f"an empty AttributesToGet answered {got!r}, expected {expected!r}"

    # The refused read changed nothing: the whole item is still served.
    whole = ddb.get_item(TableName=table, Key={"pk": {"S": "row-1"}}, ConsistentRead=True)
    assert whole.get("Item") == stored, f"the item read back as {whole.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
