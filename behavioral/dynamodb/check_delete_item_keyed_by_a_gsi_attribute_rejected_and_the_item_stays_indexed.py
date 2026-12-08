"""delete-item-keyed-by-a-gsi-attribute-rejected-and-the-item-stays-indexed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-keyed-by-a-gsi-attribute-rejected-and-the-item-stays-indexed"
GROUP = "item-key-schema"
SERVICES = ["dynamodb"]

_INDEX = "by-plate"
_CARS = [
    {"vin": {"S": "v-01"}, "plate": {"S": "KX-417"}, "colour": {"S": "teal"}},
    {"vin": {"S": "v-02"}, "plate": {"S": "QM-902"}, "colour": {"S": "rust"}},
]


def _refusal(fn):
    """(code, message) of the refusal fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _await_active(ddb, name: str, budget_s: float = 300.0) -> None:
    """Poll DescribeTable until the table and every global secondary index are ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            table = ddb.describe_table(TableName=name)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            table = {"TableStatus": "NOT_VISIBLE"}
        if table["TableStatus"] == "ACTIVE" and all(
            ix["IndexStatus"] == "ACTIVE" for ix in table.get("GlobalSecondaryIndexes", [])
        ):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name!r} and its index were not ACTIVE within {budget_s}s")
        time.sleep(1.0)


def _drop_table(ddb, name: str, budget_s: float = 300.0) -> None:
    """Delete the table once it leaves CREATING or UPDATING, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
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
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _vins_for(ddb, name: str, plate: str) -> list:
    page = ddb.query(
        TableName=name, IndexName=_INDEX, KeyConditionExpression="plate = :p",
        ExpressionAttributeValues={":p": {"S": plate}},
    )
    return sorted(i["vin"]["S"] for i in page["Items"])


def _index_converges(ddb, name: str, plate: str, want: list, budget_s: float = 60.0) -> None:
    """Poll the index for ``plate`` until it lists exactly ``want``; index reads lag the table."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _vins_for(ddb, name, plate)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the index listed {got!r} for {plate!r}, never {want!r}, in {budget_s}s")
        time.sleep(1.0)


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """DeleteItem takes only the table's own primary key: a key made of a global secondary index's
    key attribute is refused and deletes nothing, and the table-key delete then empties the index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DeleteItem.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-delgsikey-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[
            {"AttributeName": "vin", "AttributeType": "S"},
            {"AttributeName": "plate", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "vin", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "plate", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _await_active(ddb, name)

    for car in _CARS:
        ddb.put_item(TableName=name, Item=car)
    target, bystander = _CARS
    _index_converges(ddb, name, target["plate"]["S"], ["v-01"])
    _index_converges(ddb, name, bystander["plate"]["S"], ["v-02"])

    refused = _refusal(lambda: ddb.delete_item(TableName=name, Key={"plate": target["plate"]}))
    assert refused == ("ValidationException", "The provided key element does not match the schema"), (
        f"DeleteItem keyed by the index attribute answered {refused!r}"
    )

    kept = ddb.get_item(TableName=name, Key={"vin": target["vin"]}, ConsistentRead=True).get("Item")
    assert kept == target, f"after the refused delete the table holds {kept!r}, expected {target!r}"
    still = _vins_for(ddb, name, target["plate"]["S"])
    assert still == ["v-01"], f"after the refused delete the index lists {still!r} for the plate"

    old = ddb.delete_item(TableName=name, Key={"vin": target["vin"]}, ReturnValues="ALL_OLD")
    assert old.get("Attributes") == target, (
        f"the table-key delete returned {old.get('Attributes')!r}, expected the stored item"
    )
    absent = ddb.get_item(TableName=name, Key={"vin": target["vin"]}, ConsistentRead=True)
    assert "Item" not in absent, f"the deleted item still reads back: {absent.get('Item')!r}"
    _index_converges(ddb, name, target["plate"]["S"], [])
    survivor = _vins_for(ddb, name, bystander["plate"]["S"])
    assert survivor == ["v-02"], f"the other item's index entry became {survivor!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
