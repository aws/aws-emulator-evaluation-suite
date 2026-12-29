"""transact-write-items-vector-of-wrong-dimension-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-items-vector-of-wrong-dimension-rejected"
GROUP = "vector"
SERVICES = ["dynamodb"]

_DIMS = 3
_INDEX = "emb-idx"


def _floats(*values):
    return {"L": [{"N": str(v)} for v in values]}


def _search_vector(*values):
    return [{"N": str(v)} for v in values]


def _refusal(fn):
    """The (code, message, response) a refused ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response
    raise AssertionError(f"the write was expected to be refused but succeeded: {result!r}")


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


def _put(name, pk, vector):
    return {"Put": {"TableName": name, "Item": {"pk": {"S": pk}, "emb": vector}}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A transaction whose one Put carries a vector of the wrong dimension for the table's vector
    index is refused whole: its valid sibling Put is not written, and the corrected transaction
    then writes both items, which the index serves.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-txvec-")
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

    code, message, response = _refusal(lambda: ddb.transact_write_items(TransactItems=[
        _put(name, "north", _floats(1, 0, 0)),
        _put(name, "short", _floats(0, 1)),
    ]))
    assert code == "TransactionCanceledException", (
        f"the short vector in a transaction gave {code!r}: {message!r}"
    )
    expected = ("Transaction cancelled, please refer cancellation reasons for specific reasons "
                "[None, ValidationError]")
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    reasons = response.get("CancellationReasons")
    want = [
        {"Code": "None"},
        {"Code": "ValidationError",
         "Message": ("One or more parameter values are not valid. One or more parameter values "
                     "were invalid . Invalid size for parameter emb, "
                     f"Expected: {_DIMS}, Actual: 2. IndexName: {_INDEX}")},
    ]
    assert reasons == want, f"expected cancellation reasons {want!r}, got {reasons!r}"
    assert _stored(ddb, name, "north") is None, "the valid Put of a refused transaction was written"
    assert _stored(ddb, name, "short") is None, "the short-vector Put of a refused transaction was written"

    ddb.transact_write_items(TransactItems=[
        _put(name, "north", _floats(1, 0, 0)),
        _put(name, "short", _floats(0, 1, 0)),
    ])
    for pk, vector in (("north", _floats(1, 0, 0)), ("short", _floats(0, 1, 0))):
        item = _stored(ddb, name, pk)
        assert item == {"pk": {"S": pk}, "emb": vector}, f"{pk!r} read back as {item!r}"

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        results = ddb.search_vectors(
            TableName=name, IndexName=_INDEX, TopK=5, SearchVector=_search_vector(0, 1, 0),
        ).get("SearchResults", [])
        found = [r["Item"]["pk"]["S"] for r in results]
        if sorted(found) == ["north", "short"]:
            break
        assert time.monotonic() < deadline, f"the index served {found!r}, expected north and short"
        time.sleep(2)
    assert found[0] == "short", f"the nearest item to (0, 1, 0) was {found[0]!r}, expected 'short'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
