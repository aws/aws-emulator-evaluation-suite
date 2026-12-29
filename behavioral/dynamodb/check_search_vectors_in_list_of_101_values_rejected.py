"""search-vectors-in-list-of-101-values-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-vectors-in-list-of-101-values-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_INDEX = "tag-vec"
_IN_LIMIT = 100
_PROBE = [0.6, 0.8]


def _wire(values: list[float]) -> list[dict]:
    return [{"N": repr(v)} for v in values]


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 60.0)))


def _built(table: dict) -> bool:
    indexes = table.get("VectorIndexes") or []
    return table["TableStatus"] == "ACTIVE" and bool(indexes) and all(
        i.get("IndexStatus") == "ACTIVE" for i in indexes
    )


def _delete_when_built(ctx, ddb, name: str):
    """Delete ``name`` once its vector index is ACTIVE, then wait until the table is gone."""

    def undo() -> None:
        end = _cap(ctx, 300.0)
        while True:
            try:
                table = ddb.describe_table(TableName=name)["Table"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if _built(table):
                break
            if time.monotonic() > end:
                raise AssertionError(f"table {name} index never finished before delete: {table!r}")
            time.sleep(2)
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _in_search(table: str, count: int) -> dict:
    """A SearchVectors call whose condition is ``#t IN`` a list of ``count`` placeholders."""
    names = [f":t{i}" for i in range(count)]
    return dict(
        TableName=table, IndexName=_INDEX, TopK=10, SearchVector=_wire(_PROBE),
        SearchConditionExpression=f"#t IN ({', '.join(names)})",
        ExpressionAttributeNames={"#t": "tag"},
        ExpressionAttributeValues={n: {"S": f"tag-{i:03d}"} for i, n in enumerate(names)},
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An IN list in a SearchConditionExpression takes up to 100 values: 100 select the item holding
    the last one, and 101 fail with ValidationException naming the operand count.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddbvec-inlist-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "id", "AttributeType": "S"},
            {"AttributeName": "tag", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "v"},
            "Dimensions": len(_PROBE),
            "DistanceFunction": "COSINE",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [{"AttributeName": "tag", "SearchSchemaElementType": "INLINE_FILTER"}],
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_delete_when_built(ctx, ddb, table))

    end = _cap(ctx, 600.0)
    desc = ddb.describe_table(TableName=table)["Table"]
    while not _built(desc):
        assert time.monotonic() < end, f"the vector table never became ACTIVE: {desc!r}"
        time.sleep(2)
        desc = ddb.describe_table(TableName=table)["Table"]

    last_tag = f"tag-{_IN_LIMIT - 1:03d}"
    ddb.put_item(TableName=table, Item={"id": {"S": "listed"}, "tag": {"S": last_tag},
                                        "v": {"L": _wire(_PROBE)}})
    ddb.put_item(TableName=table, Item={"id": {"S": "unlisted"}, "tag": {"S": "tag-other"},
                                        "v": {"L": _wire(_PROBE)}})

    end = _cap(ctx, 120.0)
    while True:
        found = {r["Item"]["id"]["S"] for r in ddb.search_vectors(
            TableName=table, IndexName=_INDEX, TopK=10, SearchVector=_wire(_PROBE),
        )["SearchResults"]}
        if found == {"listed", "unlisted"}:
            break
        assert time.monotonic() < end, f"the unfiltered search never returned both items: {found!r}"
        time.sleep(2)

    at_limit = ddb.search_vectors(**_in_search(table, _IN_LIMIT))["SearchResults"]
    selected = sorted(r["Item"]["id"]["S"] for r in at_limit)
    assert selected == ["listed"], f"an IN list of 100 values selected {selected!r}, not ['listed']"

    over = _refusal(lambda: ddb.search_vectors(**_in_search(table, _IN_LIMIT + 1)))
    assert over == (
        "ValidationException",
        "Invalid SearchConditionExpression: The IN operator is provided with too many operands; "
        f"number of operands: {_IN_LIMIT + 1}",
    ), f"an IN list of 101 values answered {over!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
