"""update-item-condition-contains-on-literal-map-operand-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-literal-map-operand-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_UNMET = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refused(call) -> tuple:
    """``(code, message, old item)`` of the refused ``call``; an applied update raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response.get("Item")
    raise AssertionError(f"the guarded update was applied, answer {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """contains() whose first operand is a Map value is false, not a validation error: key, value
    and whole-map operands fail the write, NOT contains holds, and a List value wrapping the map
    matches.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-litmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"sku": {"S": "lamp-04"}}
    original = {**key, "step_label": {"S": "initial"}}
    ddb.put_item(TableName=table, Item=original)
    shade = {"M": {"colour": {"S": "ochre"}}}

    def stamp(condition: str, operands: dict, step: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="SET step_label = :step",
            ConditionExpression=condition,
            ExpressionAttributeValues={**operands, ":step": {"S": step}},
            ReturnValues="ALL_NEW",
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    def stored() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    for what, probe in (("its key", {"S": "colour"}), ("its value", {"S": "ochre"}),
                        ("an equal map", {"M": {"colour": {"S": "ochre"}}})):
        code, message, old = _refused(
            lambda p=probe: stamp("contains(:doc, :probe)", {":doc": shade, ":probe": p}, "matched")
        )
        assert (code, message) == _UNMET, (
            f"contains on a Map value probed with {what} answered {(code, message)!r}, expected {_UNMET!r}"
        )
        assert old == original, f"the refusal for {what} handed back {old!r}, expected {original!r}"
        now = stored()
        assert now == original, f"after the refusal for {what} the item read back as {now!r}"

    negated = stamp("NOT contains(:doc, :probe)", {":doc": shade, ":probe": {"S": "ochre"}}, "negated")
    assert negated["Attributes"] == {**key, "step_label": {"S": "negated"}}, (
        f"NOT contains on a Map value returned {negated.get('Attributes')!r}, expected step_label 'negated'"
    )

    wrapped = stamp("contains(:doc, :probe)", {":doc": {"L": [shade]}, ":probe": shade}, "listed")
    assert wrapped["Attributes"] == {**key, "step_label": {"S": "listed"}}, (
        f"contains on a List value holding the map returned {wrapped.get('Attributes')!r}"
    )
    final = stored()
    assert final == {**key, "step_label": {"S": "listed"}}, f"the item finally read back as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
