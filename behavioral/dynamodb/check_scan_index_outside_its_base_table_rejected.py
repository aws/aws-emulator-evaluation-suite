"""scan-index-outside-its-base-table-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-index-outside-its-base-table-rejected"
GROUP = "secondary-index-addressing"
SERVICES = ["dynamodb"]

_INDEX_SUFFIX = ".gsi"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) that ``fn`` raised; a success raises AssertionError naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the scan to be refused, but it returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _index_keys(ddb, table: str, index: str, want: set, budget_s: float = 90.0) -> set:
    """Partition keys an index scan returns, polled until they equal ``want`` (index propagation)."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = set()
        kwargs = {"TableName": table, "IndexName": index}
        while True:
            page = ddb.scan(**kwargs)
            seen |= {item["pk"]["S"] for item in page["Items"]}
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"index {index!r} scan returned keys {sorted(seen)!r} for {budget_s}s, "
                f"never {sorted(want)!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A global secondary index is scanned only together with its own base table: the index name on
    another table, or alone in place of a table name, is refused, while the pair serves the index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/GSI.html
    """
    ddb = ctx.client("dynamodb")
    owner = ctx.unique_name("sim2real-gsiown-")
    other = ctx.unique_name("sim2real-gsioth-")
    index = ctx.unique_name("sim2real-byshade-") + _INDEX_SUFFIX
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ddb.create_table(
        TableName=owner,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "shade", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": index,
            "KeySchema": [{"AttributeName": "shade", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, owner), "ResourceNotFoundException"))
    ddb.create_table(
        TableName=other,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, other), "ResourceNotFoundException"))
    waiter = ddb.get_waiter("table_exists")
    waiter.wait(TableName=owner, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    waiter.wait(TableName=other, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for pk, shade in (("teal-1", "teal"), ("ochre-1", "ochre"), ("bare-1", None)):
        item = {"pk": {"S": pk}}
        if shade:
            item["shade"] = {"S": shade}
        ddb.put_item(TableName=owner, Item=item)
    ddb.put_item(TableName=other, Item={"pk": {"S": "lone-1"}, "shade": {"S": "teal"}})

    keyed = {"teal-1", "ochre-1"}
    served = _index_keys(ddb, owner, index, keyed)
    assert served == keyed, (
        f"scanning the index with its base table returned keys {sorted(served)!r}; expected only "
        f"the items carrying the index key {sorted(keyed)!r}"
    )
    owner_arn = ddb.describe_table(TableName=owner)["Table"]["TableArn"]
    by_arn = {i["pk"]["S"] for i in ddb.scan(TableName=owner_arn, IndexName=index)["Items"]}
    assert by_arn == keyed, (
        f"the index scanned through its base table's ARN returned {sorted(by_arn)!r}, "
        f"expected {sorted(keyed)!r}"
    )

    other_items = ddb.scan(TableName=other, ConsistentRead=True)["Items"]
    assert [i["pk"]["S"] for i in other_items] == ["lone-1"], (
        f"a plain scan of the second table returned {other_items!r}, expected its one item"
    )
    code, message = _refusal(lambda: ddb.scan(TableName=other, IndexName=index))
    assert code == "ValidationException" and message.startswith(
        "The table does not have the specified index: ") and message.endswith(
        _INDEX_SUFFIX), (
        f"scanning the index through a table that does not own it answered {code!r}, {message!r}"
    )

    got = _refusal(lambda: ddb.scan(TableName=index))
    assert got == ("ResourceNotFoundException", "Requested resource not found"), (
        f"scanning the index name as though it were a table answered {got!r}"
    )

    again = _index_keys(ddb, owner, index, keyed)
    assert again == keyed, (
        f"after the refusals the index scan with its base table returned {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
