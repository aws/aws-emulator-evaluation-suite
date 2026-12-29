"""vector-index-inline-filter-limit-eighteen-served-nineteen-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vector-index-inline-filter-limit-eighteen-served-nineteen-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_LIMIT = 18
_DIMS = 4
_PROBE = [0.5, 0.5, 0.5, 0.5]


def _filter_names(count: int) -> list[str]:
    return [f"flt{i:02d}" for i in range(count)]


def _create_request(table: str, filters: list[str]) -> dict:
    """A one-index on-demand CreateTable whose SearchSchema lists ``filters`` as INLINE_FILTER."""
    return {
        "TableName": table,
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}]
        + [{"AttributeName": f, "AttributeType": "S"} for f in filters],
        "BillingMode": "PAY_PER_REQUEST",
        "VectorIndexes": [{
            "IndexName": "emb-idx",
            "VectorAttribute": {"AttributeName": "emb"},
            "Dimensions": _DIMS,
            "DistanceFunction": "EUCLIDEAN",
            "Projection": {"ProjectionType": "ALL"},
            "SearchSchema": [
                {"AttributeName": f, "SearchSchemaElementType": "INLINE_FILTER"} for f in filters
            ],
        }],
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) that ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _settled(table: dict) -> bool:
    indexes = table.get("VectorIndexes") or []
    return table["TableStatus"] == "ACTIVE" and bool(indexes) and all(
        i.get("IndexStatus") == "ACTIVE" for i in indexes
    )


def _drop_table(ctx, ddb, name: str):
    """Delete ``name`` once no index is still building, then wait until it is gone."""

    def undo() -> None:
        end = _deadline(ctx, 300.0)
        while True:
            try:
                table = ddb.describe_table(TableName=name)["Table"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if _settled(table) or not table.get("VectorIndexes"):
                break
            if time.monotonic() > end:
                raise AssertionError(f"table {name} never settled before delete: {table!r}")
            time.sleep(2)
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    return undo


def _item(pk: str, filters: list[str], last_value: str) -> dict:
    item = {"pk": {"S": pk}, "emb": {"L": [{"N": str(x)} for x in _PROBE]}}
    for f in filters[:-1]:
        item[f] = {"S": "same"}
    item[filters[-1]] = {"S": last_value}
    return item


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A vector index takes at most 18 INLINE_FILTER elements: 18 are accepted and the last one
    filters SearchVectors results, while 19 fail CreateTable with ValidationException.
    """
    ddb = ctx.client("dynamodb")
    served = ctx.unique_name("sim2real-ddbvec-flt18-")
    refused = ctx.unique_name("sim2real-ddbvec-flt19-")
    at_limit = _filter_names(_LIMIT)
    over_limit = _filter_names(_LIMIT + 1)

    ddb.create_table(**_create_request(served, at_limit))
    ctx.on_cleanup(_drop_table(ctx, ddb, served))

    # Registered before the call so a target that wrongly creates the table still removes it.
    ctx.on_cleanup(_drop_table(ctx, ddb, refused))
    code, message = _refusal(lambda: ddb.create_table(**_create_request(refused, over_limit)))
    assert (code, message) == (
        "ValidationException",
        f"One or more parameter values were invalid: Value '{_LIMIT + 1}' at 'SearchSchema' "
        f"failed to satisfy constraint: Member must have INLINE_FILTER count less than or "
        f"equal to {_LIMIT}",
    ), f"19 INLINE_FILTER elements answered {(code, message)!r}"

    end = _deadline(ctx, 600.0)
    table = ddb.describe_table(TableName=served)["Table"]
    while not _settled(table):
        assert time.monotonic() < end, f"the 18-filter table never became ACTIVE: {table!r}"
        time.sleep(2)
        table = ddb.describe_table(TableName=served)["Table"]
    schema = [e["AttributeName"] for e in table["VectorIndexes"][0].get("SearchSchema", [])]
    assert schema == at_limit, f"the 18-filter SearchSchema was described back as {schema!r}"

    gone_code, gone_message = _refusal(lambda: ddb.describe_table(TableName=refused))
    assert (gone_code, gone_message) == (
        "ResourceNotFoundException", f"Requested resource not found: Table: {refused} not found"
    ), f"the refused table answered DescribeTable with {(gone_code, gone_message)!r}"

    ddb.put_item(TableName=served, Item=_item("kept", at_limit, "match"))
    ddb.put_item(TableName=served, Item=_item("dropped", at_limit, "other"))

    # The index is populated asynchronously; poll until both items are searchable.
    end = _deadline(ctx, 120.0)
    while True:
        unfiltered = ddb.search_vectors(
            TableName=served, IndexName="emb-idx", TopK=10,
            SearchVector=[{"N": str(x)} for x in _PROBE],
        )["SearchResults"]
        seen = sorted(r["Item"]["pk"]["S"] for r in unfiltered)
        if seen == ["dropped", "kept"]:
            break
        assert time.monotonic() < end, f"unfiltered search never returned both items: {seen!r}"
        time.sleep(2)

    filtered = ddb.search_vectors(
        TableName=served, IndexName="emb-idx", TopK=10,
        SearchVector=[{"N": str(x)} for x in _PROBE],
        SearchConditionExpression="#last = :v",
        ExpressionAttributeNames={"#last": at_limit[-1]},
        ExpressionAttributeValues={":v": {"S": "match"}},
    )["SearchResults"]
    hits = sorted(r["Item"]["pk"]["S"] for r in filtered)
    assert hits == ["kept"], f"filtering on the 18th INLINE_FILTER returned {hits!r}, not ['kept']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
