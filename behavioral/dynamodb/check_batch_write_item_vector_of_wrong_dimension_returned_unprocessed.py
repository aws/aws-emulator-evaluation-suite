"""batch-write-item-vector-of-wrong-dimension-returned-unprocessed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-write-item-vector-of-wrong-dimension-returned-unprocessed"
GROUP = "vector"
SERVICES = ["dynamodb"]

_DIMS = 3
_INDEX = "emb-idx"


def _floats(*values):
    return {"L": [{"N": str(v)} for v in values]}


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


def _write(ddb, request_items, step):
    """BatchWriteItem's UnprocessedItems; a refusal of the whole call fails naming ``step``."""
    try:
        return ddb.batch_write_item(RequestItems=request_items).get("UnprocessedItems")
    except ClientError as exc:
        err = exc.response["Error"]
        raise AssertionError(
            f"{step}: BatchWriteItem was refused whole with {err.get('Code')!r}: {err.get('Message')!r}"
        ) from exc


def _refusal(fn):
    """The (code, message) a refused ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the lone Put was expected to be refused but succeeded: {result!r}")


def _put_request(pk, vec):
    return {"PutRequest": {"Item": {"pk": {"S": pk}, "emb": vec}}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """BatchWriteItem writes a batch's valid Puts and returns in UnprocessedItems only the Put whose
    vector exceeds the index's dimensions; resent alone that Put is a ValidationException, and with
    the right dimension it is written and served by the vector index.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-batchvec-")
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

    oversized = _put_request("long", _floats(0, 0, 1, 0))
    left_over = _write(ddb, {name: [
        _put_request("alpha", _floats(1, 0, 0)),
        oversized,
        _put_request("gamma", _floats(0, 1, 0)),
    ]}, "the mixed batch")
    assert left_over == {name: [oversized]}, (
        f"expected only the four-element Put back as unprocessed, got {left_over!r}"
    )
    assert _stored(ddb, name, "alpha") == {"pk": {"S": "alpha"}, "emb": _floats(1, 0, 0)}, (
        "the valid Put 'alpha' of the batch was not written"
    )
    assert _stored(ddb, name, "gamma") == {"pk": {"S": "gamma"}, "emb": _floats(0, 1, 0)}, (
        "the valid Put 'gamma' of the batch was not written"
    )
    assert _stored(ddb, name, "long") is None, "the four-element vector was written to the table"

    code, message = _refusal(lambda: ddb.batch_write_item(RequestItems=left_over))
    assert code == "ValidationException", f"resending the unprocessed Put alone gave {code!r}"
    expected = (
        "One or more parameter values were invalid. Invalid size for parameter emb, "
        f"Expected: {_DIMS}, Actual: 4 IndexName: {_INDEX}"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    assert _stored(ddb, name, "long") is None, "the resent four-element vector was written"

    fixed = _write(ddb, {name: [_put_request("long", _floats(0, 0, 1))]}, "the corrected Put")
    assert fixed == {}, f"the three-element Put came back unprocessed: {fixed!r}"
    assert _stored(ddb, name, "long") == {"pk": {"S": "long"}, "emb": _floats(0, 0, 1)}, (
        "the corrected Put 'long' was not written"
    )

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        results = ddb.search_vectors(
            TableName=name, IndexName=_INDEX, TopK=1,
            SearchVector=[{"N": "0"}, {"N": "0"}, {"N": "1"}],
        ).get("SearchResults", [])
        nearest = [r["Item"]["pk"]["S"] for r in results]
        if nearest == ["long"]:
            break
        assert time.monotonic() < deadline, f"the nearest item to (0, 0, 1) stayed {nearest!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
