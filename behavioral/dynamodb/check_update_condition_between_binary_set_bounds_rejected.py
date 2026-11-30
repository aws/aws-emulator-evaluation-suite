"""update-condition-between-binary-set-bounds-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-condition-between-binary-set-bounds-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]

_BS_REFUSAL = (
    "1 validation error detected: Invalid ConditionExpression: Incorrect operand type for operator or function; "
    "operator or function: BETWEEN, operand type: BS"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {answer!r}")


def _await_active(ddb, ctx, table):
    deadline = time.monotonic() + max(30.0, min(240.0, _time_left(ctx) - 60.0))
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never became ACTIVE; last status {status!r}")
        time.sleep(2)


def _as_comparable(item):
    """The item with each binary set as a frozenset, since a set carries no element order."""
    if item is None:
        return None
    return {k: ({"BS": frozenset(v["BS"])} if "BS" in v else v) for k, v in item.items()}


def _stored(ddb, table, key):
    return _as_comparable(ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item"))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses BETWEEN whose bounds are binary sets and writes nothing, while binary
    bounds are accepted: they apply the update on a B attribute and fail the condition on a BS one.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-btwbs-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "row-1"}}
    seed = {
        **key,
        "token_b": {"B": b"\x10"},
        "tokens_bs": {"BS": [b"\x01", b"\x7f"]},
        "state": {"S": "initial"},
    }
    ddb.put_item(TableName=table, Item=seed)
    seed = _as_comparable(seed)

    set_bounds = {
        ":lo": {"BS": [b"\x00"]},
        ":hi": {"BS": [b"\xff"]},
        ":next": {"S": "via-set-bounds"},
    }
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #st = :next",
        ConditionExpression="tokens_bs BETWEEN :lo AND :hi",
        ExpressionAttributeNames={"#st": "state"}, ExpressionAttributeValues=set_bounds,
    ))
    assert (code, message) == ("ValidationException", _BS_REFUSAL), (
        f"BETWEEN with BS bounds answered {code!r}: {message!r}; expected {_BS_REFUSAL!r}"
    )
    after_refusal = _stored(ddb, table, key)
    assert after_refusal == seed, (
        f"the refused update changed the item to {after_refusal!r}; expected {seed!r}"
    )

    byte_bounds = {":lo": {"B": b"\x00"}, ":hi": {"B": b"\xff"}}
    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #st = :next",
        ConditionExpression="tokens_bs BETWEEN :lo AND :hi",
        ExpressionAttributeNames={"#st": "state"},
        ExpressionAttributeValues={**byte_bounds, ":next": {"S": "via-set-attribute"}},
    ))
    assert (code, message) == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"B bounds against a BS attribute answered {code!r}: {message!r}; expected the "
        "condition to evaluate false"
    )
    assert _stored(ddb, table, key) == seed, "a failed condition still modified the item"

    applied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #st = :next",
        ConditionExpression="token_b BETWEEN :lo AND :hi",
        ExpressionAttributeNames={"#st": "state"},
        ExpressionAttributeValues={**byte_bounds, ":next": {"S": "via-byte-bounds"}},
        ReturnValues="UPDATED_NEW",
    )
    assert applied.get("Attributes") == {"state": {"S": "via-byte-bounds"}}, (
        f"B bounds on a B attribute returned {applied.get('Attributes')!r}"
    )
    final = _stored(ddb, table, key)
    assert final == {**seed, "state": {"S": "via-byte-bounds"}}, (
        f"item after the accepted update is {final!r}; only state should have changed"
    )


def _drop_table(ddb, table):
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
