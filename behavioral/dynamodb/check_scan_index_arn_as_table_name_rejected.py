"""scan-index-arn-as-table-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-index-arn-as-table-name-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

# (sku, colour); rows without a colour stay out of the sparse colour index.
_STOCK = (
    ("sku-a", "red"),
    ("sku-b", None),
    ("sku-c", "blue"),
    ("sku-d", None),
)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes):
    """A teardown running ``fn`` that treats only the named not-found codes as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_table(ddb, name) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _skus(ddb, **scan_args):
    """Every sku a Scan with ``scan_args`` returns, across pages."""
    found, start = [], None
    while True:
        args = dict(scan_args)
        if start:
            args["ExclusiveStartKey"] = start
        page = ddb.scan(**args)
        found.extend(row["sku"]["S"] for row in page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            return sorted(found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Scan takes a table ARN in TableName and the index in IndexName, reading the sparse index;
    an index ARN in TableName is refused by validation and reads nothing.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Scan.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-idxarn-")
    index = "by-colour"

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "sku", "AttributeType": "S"},
            {"AttributeName": "colour", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[
            {
                "IndexName": index,
                "KeySchema": [{"AttributeName": "colour", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    described = ddb.describe_table(TableName=table)["Table"]
    table_arn = described["TableArn"]
    index_arn = described["GlobalSecondaryIndexes"][0]["IndexArn"]
    assert index_arn == f"{table_arn}/index/{index}", (
        f"the index ARN has shape {index_arn.split(':')[-1]!r}, expected table/<name>/index/{index}"
    )

    for sku, colour in _STOCK:
        row = {"sku": {"S": sku}}
        if colour:
            row["colour"] = {"S": colour}
        ddb.put_item(TableName=table, Item=row)

    # The index fills asynchronously; poll until both coloured rows are visible through the ARN.
    want = ["sku-a", "sku-c"]
    deadline = time.monotonic() + min(120.0, max(10.0, ctx.time_left() - 60.0))
    while True:
        seen = _skus(ddb, TableName=table_arn, IndexName=index)
        if seen == want:
            break
        assert time.monotonic() < deadline, (
            f"a Scan naming the table ARN and the index returned {seen!r}, expected {want!r}"
        )
        time.sleep(1)

    head = "1 validation error detected: Value '"
    tail = (
        "' at 'tableName' failed to satisfy constraint: Valid ARN format is "
        "'arn:<awsPartition>:<vendor>:<region>:<subscriber>:resourceType/resourceName', where "
        "Resource name must have length less than or equal to 255, Resource name must have "
        "length greater than or equal to 3, Resource name must satisfy regular expression "
        "pattern: [a-zA-Z0-9_.-]+"
    )
    for label, request in (
        ("the index ARN", {"TableName": index_arn}),
        ("the index ARN and the index", {"TableName": index_arn, "IndexName": index}),
    ):
        code, message = _refusal(lambda request=request: ddb.scan(**request))
        assert code == "ValidationException", f"a Scan naming {label} gave {code!r}"
        assert message.startswith(head) and message.endswith(tail), (
            f"a Scan naming {label} gave the message {message!r}"
        )

    every = _skus(ddb, TableName=table_arn, ConsistentRead=True)
    assert every == ["sku-a", "sku-b", "sku-c", "sku-d"], (
        f"a Scan of the base table by its ARN returned {every!r}, expected all four rows"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
