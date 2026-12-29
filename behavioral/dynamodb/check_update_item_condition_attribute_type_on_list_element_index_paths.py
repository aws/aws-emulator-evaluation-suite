"""update-item-condition-attribute-type-on-list-element-index-paths."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-attribute-type-on-list-element-index-paths"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _cleanup_call(undo, *gone_codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update was applied: {answer!r}")


def _canon(value):
    """An attribute value with set members sorted, since a set is returned in no fixed order."""
    if isinstance(value, dict):
        return {k: sorted(v) if k in ("SS", "NS", "BS") else _canon(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_canon(v) for v in value]
    return value


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type on a list element path reads that element's own type, through to a map key
    inside it; a different type or an index past the end fails the UpdateItem condition.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-atidx-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "ref", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "ref", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_call(lambda: ddb.delete_table(TableName=table),
                                 "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"ref": {"S": "kit-22"}}
    stored = {
        **key,
        "parts": {"L": [
            {"M": {"sku": {"S": "bolt-m4"}, "qty": {"N": "12"}}},
            {"S": "loose washer"},
            {"L": [{"N": "1"}, {"N": "2"}]},
            {"NS": ["5", "8"]},
        ]},
        "marks": {"SS": ["init"]},
    }
    ddb.put_item(TableName=table, Item=stored)

    def mark(path: str, type_name: str, label: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #m :label",
            ConditionExpression=f"attribute_type({path}, :t)",
            ExpressionAttributeNames={"#m": "marks", "#p": "parts"},
            ExpressionAttributeValues={":label": {"SS": [label]}, ":t": {"S": type_name}},
        )

    for path, type_name in (("#p[1]", "M"), ("#p[0]", "L"), ("#p[3]", "SS"), ("#p[4]", "S"),
                            ("#p[0].sku", "N")):
        got = _refused(lambda p=path, t=type_name: mark(p, t, f"miss-{t}"))
        assert got == _FAILED, f"attribute_type({path}, {type_name}) answered {got!r}, expected {_FAILED!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(unchanged) == _canon(stored), f"five refused updates left the item as {unchanged!r}"

    applied = {"init"}
    for path, type_name in (("#p[0]", "M"), ("#p[1]", "S"), ("#p[2]", "L"), ("#p[3]", "NS"),
                            ("#p[0].sku", "S"), ("#p[2][1]", "N")):
        label = f"{path.replace('#p', 'parts')}:{type_name}"
        mark(path, type_name, label)
        applied.add(label)

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert set(final["marks"]["SS"]) == applied, (
        f"marks is {sorted(final['marks']['SS'])!r}, expected {sorted(applied)!r}"
    )
    assert _canon(final["parts"]) == _canon(stored["parts"]), f"the list changed to {final['parts']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
