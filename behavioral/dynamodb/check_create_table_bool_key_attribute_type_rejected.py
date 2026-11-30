"""create-table-bool-key-attribute-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-table-bool-key-attribute-type-rejected'
GROUP = 'validation'
SERVICES = ['dynamodb']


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _definitions(sort_type: str) -> list[dict]:
    return [
        {"AttributeName": "part", "AttributeType": "S"},
        {"AttributeName": "blob", "AttributeType": sort_type},
    ]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Key attributes are typed only S, N or B: BOOL, an item type, is refused for a sort key and no
    table appears; declared B, the sort key orders a partition by unsigned byte comparison.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-keytype-")
    keys = [
        {"AttributeName": "part", "KeyType": "HASH"},
        {"AttributeName": "blob", "KeyType": "RANGE"},
    ]
    common = {
        "TableName": name,
        "KeySchema": keys,
        "BillingMode": "PAY_PER_REQUEST",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    # Net for a create that should be refused: a target that accepts it leaves a table behind.
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    got = _refusal(lambda: ddb.create_table(AttributeDefinitions=_definitions("BOOL"), **common))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'BOOL' at 'attributeDefinitions.2.member.attributeType' "
        "failed to satisfy constraint: Member must satisfy enum value set: [B, N, S]",
    ), f"a BOOL sort key definition answered {got!r}"

    absent = _refusal(lambda: ddb.describe_table(TableName=name))
    assert absent == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {name} not found",
    ), f"after the refused create, DescribeTable answered {absent!r}"

    ddb.create_table(AttributeDefinitions=_definitions("B"), **common)
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    described = {
        d["AttributeName"]: d["AttributeType"]
        for d in ddb.describe_table(TableName=name)["Table"]["AttributeDefinitions"]
    }
    assert described == {"part": "S", "blob": "B"}, f"attribute definitions read back {described!r}"

    # Written out of order; 0x80 sorts after 0x7f only when bytes compare unsigned.
    written = [b"\x80\x00", b"\x01", b"\x7f\xff", b"\x80"]
    for value in written:
        ddb.put_item(TableName=name, Item={"part": {"S": "p"}, "blob": {"B": value}})

    pages = ddb.get_paginator("query").paginate(
        TableName=name,
        KeyConditionExpression="part = :p",
        ExpressionAttributeValues={":p": {"S": "p"}},
        ConsistentRead=True,
    )
    order = [item["blob"]["B"] for page in pages for item in page["Items"]]
    assert order == sorted(written), (
        f"Query returned sort keys {[v.hex() for v in order]!r}, "
        f"expected unsigned byte order {[v.hex() for v in sorted(written)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
