"""update-item-begins-with-on-stored-list-map-set-and-bool-is-false."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-begins-with-on-stored-list-map-set-and-bool-is-false"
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
    """begins_with with a String prefix is parsed for any path but holds only on a String: on a
    stored List, Map, String Set or Boolean it is false and the write is refused unapplied.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bwtypes-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _remove_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"doc": {"S": "invoice-77"}}
    # Every non-string value holds "inv" where a string reading of it could find a prefix.
    stored = {
        **key,
        "title": {"S": "inv-2024-draft"},
        "lines": {"L": [{"S": "inv-line-a"}, {"S": "inv-line-b"}]},
        "meta": {"M": {"inv": {"S": "inv-ref"}}},
        "labels": {"SS": ["inv-open", "inv-paid"]},
        "flag": {"BOOL": True},
        "hits": {"N": "0"},
    }
    ddb.put_item(TableName=table, Item=stored)

    def count_if_prefixed(attr: str, prefix: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression="begins_with(#a, :p)",
            ExpressionAttributeNames={"#a": attr},
            ExpressionAttributeValues={":one": {"N": "1"}, ":p": {"S": prefix}},
            ReturnValues="UPDATED_NEW",
        )

    for attr, prefix in (("lines", "inv"), ("meta", "inv"), ("labels", "inv"), ("flag", "t")):
        got = _refused(lambda a=attr, p=prefix: count_if_prefixed(a, p))
        assert got == _FAILED, (
            f"begins_with({attr}, {prefix!r}) on a stored {next(iter(stored[attr]))} answered "
            f"{got!r}, expected {_FAILED!r}"
        )

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(unchanged) == _canon(stored), f"the refused writes changed the item to {unchanged!r}"

    # The legal neighbour: the same prefix on the String attribute holds and the write applies.
    applied = count_if_prefixed("title", "inv")
    assert applied.get("Attributes") == {"hits": {"N": "1"}}, (
        f"begins_with(title, 'inv') on a String returned {applied.get('Attributes')!r}"
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert _canon(final) == _canon({**stored, "hits": {"N": "1"}}), (
        f"after the one applied write the item reads {final!r}, expected hits 1 and nothing else changed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
