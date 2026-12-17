"""update-item-contains-set-operand-against-set-path-is-false."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-contains-set-operand-against-set-path-is-false"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes are taken as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal ``fn`` raises; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call should have been refused but was applied: {out!r}")


def _canon(item: dict) -> dict:
    """The item with each set's elements sorted, since a set's order is not part of its value."""
    return {k: ({t: sorted(v)} if t in ("SS", "NS", "BS") else {t: v})
            for k, attr in item.items() for t, v in attr.items()}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """contains on a String Set matches one element: a String Set operand is parsed but never an
    element, even one equal to the stored set, so the write is refused unapplied; the element applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-cntset-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "team", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "team", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"team": {"S": "platform"}}
    members = ["ana", "kofi", "lin"]
    stored = {**key, "members": {"SS": members}}
    ddb.put_item(TableName=table, Item=stored)

    def approve_if_member(operand: dict):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET approved = :yes",
            ConditionExpression="contains(#m, :who)",
            ExpressionAttributeNames={"#m": "members"},
            ExpressionAttributeValues={":who": operand, ":yes": {"BOOL": True}},
        )

    for label, operand in (("a one-element subset", {"SS": ["kofi"]}),
                           ("the whole stored set", {"SS": list(members)})):
        got = _refused(lambda o=operand: approve_if_member(o))
        assert got == _FAILED, (
            f"contains(members, {label} as a String Set) answered {got!r}, expected {_FAILED!r}"
        )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(unchanged) == _canon(stored), f"the refused writes changed the item to {unchanged!r}"

    # The legal neighbour: the set's element type as the operand.
    approve_if_member({"S": "kofi"})
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(final) == _canon({**stored, "approved": {"BOOL": True}}), (
        f"contains(members, 'kofi') did not apply its write; the item reads {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
