"""update-list-append-over-if-not-exists-keeps-element-types."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-over-if-not-exists-keeps-element-types"
GROUP = "update-expression-grammar"
SERVICES = ["dynamodb"]

_APPEND = "SET journal = list_append(if_not_exists(journal, :empty), :entries)"

_FIRST = [
    {"M": {"step": {"N": "1"}, "ok": {"BOOL": True}}},
    {"NS": ["4", "8"]},
]
_SECOND = [
    {"NULL": True},
    {"L": [{"S": "inner"}, {"N": "2"}]},
]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _canon(value):
    """A typed value with its set members sorted, so equal sets compare equal."""
    (kind, inner), = value.items()
    if kind in ("NS", "SS", "BS"):
        return {kind: sorted(inner)}
    if kind == "L":
        return {"L": [_canon(v) for v in inner]}
    if kind == "M":
        return {"M": {k: _canon(v) for k, v in inner.items()}}
    return {kind: inner}


def _rejection(call):
    try:
        returned = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"list_append was expected to be refused, but returned {returned!r}")


def _settle(ddb, ctx, table):
    end = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > end:
            raise AssertionError(f"table did not reach ACTIVE; it reads {status!r}")
        time.sleep(2)


def _delete(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """list_append(if_not_exists(l, :empty), :v) starts a list on an absent attribute and extends
    it later, keeping each element's map, set, null and list type; a set operand is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-lappend-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "stream", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "stream", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete(ddb, table))
    _settle(ddb, ctx, table)

    key = {"stream": {"S": "events"}}
    empty = {":empty": {"L": []}}

    def journal():
        item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item", {})
        assert "journal" in item, f"the item holds no journal attribute: {item!r}"
        return _canon(item["journal"])

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_APPEND,
        ExpressionAttributeValues={**empty, ":entries": {"L": _FIRST}},
    )
    started = journal()
    assert started == _canon({"L": _FIRST}), (
        f"the first append on an absent attribute stored {started!r}, expected {_FIRST!r}"
    )

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_APPEND,
        ExpressionAttributeValues={**empty, ":entries": {"L": _SECOND}},
    )
    extended = journal()
    assert extended == _canon({"L": _FIRST + _SECOND}), (
        f"the second append stored {extended!r}, expected the first entries then {_SECOND!r}"
    )

    code, message = _rejection(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression=_APPEND,
        ExpressionAttributeValues={**empty, ":entries": {"SS": ["x", "y"]}},
    ))
    expected = (
        "1 validation error detected: Invalid UpdateExpression: Incorrect operand type for "
        "operator or function; operator or function: list_append, operand type: SS"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a string-set operand answered {code!r}: {message!r}; expected {expected!r}"
    )
    after = journal()
    assert after == extended, f"the refused append changed the journal to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
