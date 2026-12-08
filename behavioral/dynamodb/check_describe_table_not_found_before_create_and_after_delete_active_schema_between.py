"""describe-table-not-found-before-create-and-after-delete-active-schema-between."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-table-not-found-before-create-and-after-delete-active-schema-between"
GROUP = "table-lifecycle"
SERVICES = ["dynamodb"]

_ATTRS = [
    {"AttributeName": "device", "AttributeType": "S"},
    {"AttributeName": "seq", "AttributeType": "N"},
]
_KEYS = [
    {"AttributeName": "device", "KeyType": "HASH"},
    {"AttributeName": "seq", "KeyType": "RANGE"},
]
_NOT_FOUND = "ResourceNotFoundException"
_NOT_FOUND_PREFIX = "Requested resource not found: Table: "
_NOT_FOUND_SUFFIX = " not found"
_ITEM_NOT_FOUND = "Requested resource not found"


def _refusal(fn):
    """(code, message) of the refusal fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _assert_table_not_found(got: tuple, name: str, what: str) -> None:
    """A missing table answers ResourceNotFoundException whose fixed message frames that table's name."""
    code, message = got
    assert code == _NOT_FOUND, f"{what} answered code {code!r}, expected {_NOT_FOUND!r}"
    assert message.startswith(_NOT_FOUND_PREFIX) and message.endswith(_NOT_FOUND_SUFFIX), (
        f"{what} answered message {message!r}, expected "
        f"{_NOT_FOUND_PREFIX!r} + table name + {_NOT_FOUND_SUFFIX!r}"
    )
    named = message[len(_NOT_FOUND_PREFIX):-len(_NOT_FOUND_SUFFIX)]
    assert named == name, f"{what} named a table of {len(named)} characters, not the requested one"


def _drop_table(ddb, name: str, budget_s: float = 240.0) -> None:
    """Delete the table once it leaves CREATING or UPDATING, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOT_FOUND:
                return
            raise
        if status in ("ACTIVE", "DELETING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} stayed {status} for {budget_s}s; not deleted")
        time.sleep(1.0)
    if status == "ACTIVE":
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _wait_active(ddb, name: str, budget_s: float) -> dict:
    """Poll DescribeTable until the new table is ACTIVE; a not-yet-visible table is waited on."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            table = ddb.describe_table(TableName=name)["Table"]
            if table["TableStatus"] == "ACTIVE":
                return table
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _NOT_FOUND:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} was not ACTIVE within {budget_s}s")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeTable refuses a table name before CreateTable and after DeleteTable completes; in
    between the table turns ACTIVE with the requested schema, by name and by ARN, and serves items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-describe-life-")

    before = _refusal(lambda: ddb.describe_table(TableName=name))
    _assert_table_not_found(before, name, "DescribeTable of a table never created")

    created = ddb.create_table(
        TableName=name, AttributeDefinitions=_ATTRS, KeySchema=_KEYS,
        BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    assert created["TableStatus"] in ("CREATING", "ACTIVE"), (
        f"CreateTable answered TableStatus {created['TableStatus']!r}"
    )

    table = _wait_active(ddb, name, min(240.0, ctx.time_left()))
    assert table["TableName"] == name, f"DescribeTable named {table['TableName']!r}, not {name!r}"
    assert table["KeySchema"] == _KEYS, f"KeySchema was {table['KeySchema']!r}, expected {_KEYS!r}"
    got_attrs = sorted(table["AttributeDefinitions"], key=lambda a: a["AttributeName"])
    assert got_attrs == _ATTRS, f"AttributeDefinitions were {got_attrs!r}, expected {_ATTRS!r}"
    assert table["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
        f"BillingModeSummary was {table.get('BillingModeSummary')!r}"
    )
    assert table["TableId"] == created["TableId"], "DescribeTable reported another TableId than CreateTable"
    assert table["TableArn"] == f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{name}", (
        f"TableArn {table['TableArn']!r} is not this table's ARN"
    )

    by_arn = ddb.describe_table(TableName=table["TableArn"])["Table"]
    assert (by_arn["TableName"], by_arn["TableId"]) == (name, table["TableId"]), (
        f"DescribeTable by ARN described {by_arn['TableName']!r}, not the created table"
    )

    item = {"device": {"S": "d-1"}, "seq": {"N": "7"}, "reading": {"N": "21.5"}}
    ddb.put_item(TableName=name, Item=item)
    read = ddb.get_item(TableName=name, Key={"device": item["device"], "seq": item["seq"]},
                        ConsistentRead=True)
    assert read.get("Item") == item, f"the new table returned {read.get('Item')!r}, expected {item!r}"

    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    after = _refusal(lambda: ddb.describe_table(TableName=name))
    _assert_table_not_found(after, name, "DescribeTable of the deleted table")
    gone = _refusal(lambda: ddb.put_item(TableName=name, Item=item))
    assert gone == (_NOT_FOUND, _ITEM_NOT_FOUND), f"PutItem into the deleted table answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
