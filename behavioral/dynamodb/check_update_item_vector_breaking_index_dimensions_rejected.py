"""update-item-vector-breaking-index-dimensions-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-vector-breaking-index-dimensions-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_DIMS = 3
_INDEX = "emb-idx"


def _floats(*values):
    return {"L": [{"N": str(v)} for v in values]}


def _refusal(fn):
    """The (code, message) a refused ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the update was expected to be refused but succeeded: {result!r}")


def _cap(ctx, wanted_s):
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _drop_table(ddb, name):
    """Delete the table, waiting out a CREATING state that refuses the delete."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _await_ready(ctx, ddb, name):
    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        indexes = table.get("VectorIndexes") or []
        if table["TableStatus"] == "ACTIVE" and indexes and all(
            i.get("IndexStatus") == "ACTIVE" for i in indexes
        ):
            return
        assert time.monotonic() < deadline, f"table or vector index not ACTIVE in time: {table!r}"
        time.sleep(2)


def _stored(ddb, name, pk):
    return ddb.get_item(TableName=name, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


def _nearest_becomes(ctx, ddb, name, query, want):
    """Poll SearchVectors until the result keys equal ``want``, nearest first."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        results = ddb.search_vectors(
            TableName=name, IndexName=_INDEX, TopK=5, SearchVector=[{"N": str(v)} for v in query],
        ).get("SearchResults", [])
        keys = [r["Item"]["pk"]["S"] for r in results]
        if keys == want:
            return
        assert time.monotonic() < deadline, f"a search near {query!r} returned {keys!r}, expected {want!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateItem is checked against the vector index on the value it would store: a list_append
    past the index's dimensions or a string element is refused and the stored vector is unchanged,
    while a list_append that lands at the dimensions or a numeric in-place element set is indexed.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-updvec-")
    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        VectorIndexes=[{
            "IndexName": _INDEX,
            "VectorAttribute": {"AttributeName": "emb"},
            "Dimensions": _DIMS,
            "DistanceFunction": "COSINE",
            "Projection": {"ProjectionType": "ALL"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _await_ready(ctx, ddb, name)

    ddb.put_item(TableName=name, Item={"pk": {"S": "bare"}, "note": {"S": "no vector yet"}})
    ddb.put_item(TableName=name, Item={"pk": {"S": "east"}, "emb": _floats(1, 0, 0)})
    # An item without the vector attribute is never indexed, so only the vector-bearing item answers.
    _nearest_becomes(ctx, ddb, name, (1, 0, 0), ["east"])

    code, message = _refusal(lambda: ddb.update_item(
        TableName=name, Key={"pk": {"S": "east"}},
        UpdateExpression="SET emb = list_append(emb, :more)",
        ExpressionAttributeValues={":more": _floats(0)},
    ))
    assert code == "ValidationException", f"growing the vector to four elements gave {code!r}"
    assert message == "Schema violation", f"the list_append refusal said {message!r}"
    assert _stored(ddb, name, "east") == {"pk": {"S": "east"}, "emb": _floats(1, 0, 0)}, (
        "the refused list_append changed the stored vector"
    )

    code, message = _refusal(lambda: ddb.update_item(
        TableName=name, Key={"pk": {"S": "east"}},
        UpdateExpression="SET emb[1] = :word",
        ExpressionAttributeValues={":word": {"S": "up"}},
    ))
    assert code == "ValidationException", f"a string vector element gave {code!r}"
    assert message == "Schema violation", f"the string element refusal said {message!r}"
    assert _stored(ddb, name, "east") == {"pk": {"S": "east"}, "emb": _floats(1, 0, 0)}, (
        "the refused element update changed the stored vector"
    )

    # The same list_append shape on the indexed attribute is accepted when the result has the
    # index's dimensions, so the refusal above is owed to the fourth element alone.
    ddb.update_item(
        TableName=name, Key={"pk": {"S": "bare"}},
        UpdateExpression="SET emb = list_append(:head, :more)",
        ExpressionAttributeValues={":head": _floats(0, 1), ":more": _floats(0)},
    )
    assert _stored(ddb, name, "bare") == {
        "pk": {"S": "bare"}, "note": {"S": "no vector yet"}, "emb": _floats(0, 1, 0),
    }, "the list_append at the index's dimensions did not store (0, 1, 0)"
    _nearest_becomes(ctx, ddb, name, (0, 1, 0), ["bare", "east"])

    ddb.update_item(
        TableName=name, Key={"pk": {"S": "east"}}, UpdateExpression="SET emb[0] = :z, emb[2] = :o",
        ExpressionAttributeValues={":z": {"N": "0"}, ":o": {"N": "1"}},
    )
    assert _stored(ddb, name, "east") == {"pk": {"S": "east"}, "emb": _floats(0, 0, 1)}, (
        "the element-wise update did not store (0, 0, 1)"
    )
    _nearest_becomes(ctx, ddb, name, (0, 0, 1), ["east", "bare"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
