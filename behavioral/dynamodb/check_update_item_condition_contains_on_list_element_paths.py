"""update-item-condition-contains-on-list-element-paths."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-list-element-paths"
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
    """contains on a list element path tests that element by its own type: a substring of a String
    element, a whole member of a set element, an element of a nested List; misses fail the write.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-cidx-")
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

    key = {"ref": {"S": "ticket-81"}}
    stored = {
        **key,
        "fields": {"L": [
            {"S": "ship by friday"},
            {"SS": ["red", "blue"]},
            {"L": [{"S": "fri"}, {"N": "4"}]},
        ]},
        "marks": {"SS": ["init"]},
    }
    ddb.put_item(TableName=table, Item=stored)

    def mark(path: str, operand: dict, label: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD #m :label",
            ConditionExpression=f"contains({path}, :v)",
            ExpressionAttributeNames={"#m": "marks", "#f": "fields"},
            ExpressionAttributeValues={":label": {"SS": [label]}, ":v": operand},
        )

    misses = (
        ("#f[0]", {"S": "monday"}),
        ("#f[1]", {"S": "re"}),
        ("#f[2]", {"S": "fr"}),
        ("#f[2]", {"S": "4"}),
        ("#f[3]", {"S": "fri"}),
    )
    for n, (path, operand) in enumerate(misses):
        got = _refused(lambda p=path, o=operand, i=n: mark(p, o, f"miss-{i}"))
        assert got == _FAILED, f"contains({path}, {operand!r}) answered {got!r}, expected {_FAILED!r}"

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(unchanged) == _canon(stored), f"five refused updates left the item as {unchanged!r}"

    hits = (
        ("#f[0]", {"S": "by fri"}, "string-substring"),
        ("#f[1]", {"S": "red"}, "set-member"),
        ("#f[2]", {"S": "fri"}, "list-string"),
        ("#f[2]", {"N": "4"}, "list-number"),
    )
    for path, operand, label in hits:
        mark(path, operand, label)

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"init"} | {label for _, _, label in hits}
    assert set(final["marks"]["SS"]) == want, (
        f"marks is {sorted(final['marks']['SS'])!r}, expected {sorted(want)!r}"
    )
    assert _canon(final["fields"]) == _canon(stored["fields"]), f"the list changed to {final['fields']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
