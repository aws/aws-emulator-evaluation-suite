"""create-table-duplicate-by-arn-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-duplicate-by-arn-rejected"
GROUP = "tables"
SERVICES = ["dynamodb"]

_SIMPLE = {
    "KeySchema": [{"AttributeName": "acct", "KeyType": "HASH"}],
    "AttributeDefinitions": [{"AttributeName": "acct", "AttributeType": "S"}],
    "BillingMode": "PAY_PER_REQUEST",
}
_COMPOSITE = {
    "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"},
                  {"AttributeName": "seq", "KeyType": "RANGE"}],
    "AttributeDefinitions": [{"AttributeName": "region", "AttributeType": "S"},
                             {"AttributeName": "seq", "AttributeType": "N"}],
    "BillingMode": "PAY_PER_REQUEST",
}


def _code_and_message(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the duplicate CreateTable was accepted: {made!r}")


def _drop(ddb, name: str) -> None:
    """Delete ``name`` (not-found means already gone) and wait until DescribeTable misses it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTable given the ARN of a fresh name creates that table, and given the ARN of an existing
    table is refused as in use, whatever key schema it asks for, leaving the table and its item intact.
    """
    ddb = ctx.client("dynamodb")
    first = ctx.unique_name("sim2real-ddbca-")
    ddb.create_table(TableName=first, Tags=[{"Key": "sim2real", "Value": CHECK}], **_SIMPLE)
    ctx.on_cleanup(lambda n=first: _drop(ddb, n))
    ddb.get_waiter("table_exists").wait(TableName=first, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    before = ddb.describe_table(TableName=first)["Table"]
    arn = before["TableArn"]
    item = {"acct": {"S": "AnyCompany"}, "tier": {"S": "gold"}}
    ddb.put_item(TableName=first, Item=item)

    second = ctx.unique_name("sim2real-ddbca-")
    second_arn = f"{arn.rsplit('/', 1)[0]}/{second}"
    made = ddb.create_table(TableName=second_arn, Tags=[{"Key": "sim2real", "Value": CHECK}], **_SIMPLE)
    ctx.on_cleanup(lambda n=second: _drop(ddb, n))
    assert made["TableDescription"]["TableName"] == second, (
        f"CreateTable by ARN named the table {made['TableDescription']['TableName']!r}, not {second!r}"
    )
    ddb.get_waiter("table_exists").wait(TableName=second, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    assert ddb.describe_table(TableName=second)["Table"]["TableArn"] == second_arn, (
        "the table created by ARN does not report the ARN it was created with"
    )

    in_use = ("ResourceInUseException", f"Table already exists: {first}")
    same = _code_and_message(lambda: ddb.create_table(TableName=arn, **_SIMPLE))
    assert same == in_use, f"duplicate CreateTable by ARN gave {same!r}, wanted {in_use!r}"
    other = _code_and_message(lambda: ddb.create_table(TableName=arn, **_COMPOSITE))
    assert other == in_use, f"duplicate CreateTable by ARN with a new key schema gave {other!r}"

    after = ddb.describe_table(TableName=first)["Table"]
    assert after["TableId"] == before["TableId"], "the refused creates replaced the existing table"
    assert after["KeySchema"] == _SIMPLE["KeySchema"], f"key schema changed to {after['KeySchema']!r}"
    kept = ddb.get_item(TableName=first, Key={"acct": item["acct"]}, ConsistentRead=True).get("Item")
    assert kept == item, f"the existing table's item reads {kept!r} after the refused creates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
