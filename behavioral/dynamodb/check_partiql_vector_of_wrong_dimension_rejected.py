"""partiql-vector-of-wrong-dimension-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-vector-of-wrong-dimension-rejected"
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
    raise AssertionError(f"the statement was expected to be refused but succeeded: {result!r}")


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


def _size_message(actual):
    return ("One or more parameter values are not valid. One or more parameter values were "
            f"invalid . Invalid size for parameter emb, Expected: {_DIMS}, Actual: {actual}. "
            f"IndexName: {_INDEX}")


def _stored(ddb, name, pk):
    return ddb.get_item(TableName=name, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """PartiQL INSERT and UPDATE writing a vector of the wrong dimension for the table's vector index
    are refused without a write, a batch of statements fails only the offending one, and a correct
    INSERT is written and served by the index.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-sqlvec-")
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

    insert = f"INSERT INTO \"{name}\" VALUE {{'pk': ?, 'emb': ?}}"
    code, message = _refusal(lambda: ddb.execute_statement(
        Statement=insert, Parameters=[{"S": "pair"}, _floats(1, 0)],
    ))
    assert code == "ValidationException", f"a two-element INSERT gave {code!r}: {message!r}"
    assert message == _size_message(2), f"the INSERT refusal said {message!r}"
    assert _stored(ddb, name, "pair") is None, "the refused INSERT wrote its item"

    ddb.execute_statement(Statement=insert, Parameters=[{"S": "west"}, _floats(1, 0, 0)])
    assert _stored(ddb, name, "west") == {"pk": {"S": "west"}, "emb": _floats(1, 0, 0)}, (
        "the three-element INSERT was not written"
    )

    update = f"UPDATE \"{name}\" SET emb = ? WHERE pk = ?"
    code, message = _refusal(lambda: ddb.execute_statement(
        Statement=update, Parameters=[_floats(0, 1, 0, 0), {"S": "west"}],
    ))
    assert code == "ValidationException", f"a four-element UPDATE gave {code!r}: {message!r}"
    assert message == _size_message(4), f"the UPDATE refusal said {message!r}"
    assert _stored(ddb, name, "west") == {"pk": {"S": "west"}, "emb": _floats(1, 0, 0)}, (
        "the refused UPDATE changed the stored vector"
    )

    responses = ddb.batch_execute_statement(Statements=[
        {"Statement": insert, "Parameters": [{"S": "south"}, _floats(0, 1, 0)]},
        {"Statement": insert, "Parameters": [{"S": "wide"}, _floats(0, 0, 1, 1)]},
    ])["Responses"]
    want = [
        {"TableName": name},
        {"TableName": name, "Error": {"Code": "ValidationError", "Message": _size_message(4)}},
    ]
    assert responses == want, f"the statement batch answered {responses!r}, expected {want!r}"
    assert _stored(ddb, name, "south") == {"pk": {"S": "south"}, "emb": _floats(0, 1, 0)}, (
        "the valid statement of the batch was not written"
    )
    assert _stored(ddb, name, "wide") is None, "the four-element statement of the batch was written"

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        results = ddb.search_vectors(
            TableName=name, IndexName=_INDEX, TopK=5,
            SearchVector=[{"N": "0"}, {"N": "1"}, {"N": "0"}],
        ).get("SearchResults", [])
        keys = [r["Item"]["pk"]["S"] for r in results]
        if keys == ["south", "west"]:
            break
        assert time.monotonic() < deadline, f"a search near (0, 1, 0) returned {keys!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
