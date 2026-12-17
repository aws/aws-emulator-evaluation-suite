"""update-item-aliased-bracketed-name-in-two-clauses-overlap-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-aliased-bracketed-name-in-two-clauses-overlap-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

_OVERLAP = (
    "1 validation error detected: Invalid UpdateExpression: Two document paths overlap with "
    "each other; must remove or "
    "rewrite one of these paths; path one: [shelf[2]], path two: [shelf[2]]"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SET and REMOVE through one alias for the name 'shelf[2]' overlap and are refused with the
    literal name as a single path element; SET on it beside REMOVE shelf[2] of the list applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-brovl-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "aisle", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "aisle", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"aisle": {"S": "north"}}
    shelf = {"L": [{"N": "10"}, {"N": "20"}, {"N": "30"}]}
    ddb.put_item(TableName=table, Item={**key, "shelf": shelf, "shelf[2]": {"N": "5"}})
    alias = {"#odd": "shelf[2]"}

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #odd = :n REMOVE #odd",
        ExpressionAttributeNames=alias, ExpressionAttributeValues={":n": {"N": "6"}},
    ))
    assert got == ("ValidationException", _OVERLAP), (
        f"SET and REMOVE of the aliased name answered {got!r}, expected {_OVERLAP!r}"
    )
    item = stored()
    assert item == {**key, "shelf": shelf, "shelf[2]": {"N": "5"}}, (
        f"the refused update must leave the item as written: {item!r}"
    )

    # Legal neighbour: the list element shelf[2] is a different path from the literal name.
    applied = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET #odd = :n REMOVE shelf[2]",
        ExpressionAttributeNames=alias, ExpressionAttributeValues={":n": {"N": "6"}},
        ReturnValues="ALL_NEW",
    )
    want = {**key, "shelf": {"L": [{"N": "10"}, {"N": "20"}]}, "shelf[2]": {"N": "6"}}
    assert applied.get("Attributes") == want, (
        f"SET of the literal name beside REMOVE of the list element returned "
        f"{applied.get('Attributes')!r}, expected {want!r}"
    )
    item = stored()
    assert item == want, f"the applied update stored {item!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
