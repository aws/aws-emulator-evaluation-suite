"""update-item-attribute-type-map-holds-for-empty-and-nested-maps."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-map-holds-for-empty-and-nested-maps"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _guarded_delete(undo, *gone_codes: str):
    """Cleanup that calls ``undo``; it returns quietly only when AWS says the thing is gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until_active(ddb, ctx, table: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, inside the time the check has left."""
    limit = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"table {table!r} still {status!r} when the wait ran out")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_type(path, M) holds for an empty map and for a map reached by a nested path, so
    the guarded UpdateItem writes; the same guard on a string inside the map fails unchanged.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-atm-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded_delete(lambda: ddb.delete_table(TableName=table),
                                   "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"pk": {"S": "doc-1"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "blank": {"M": {}},
        "m_out": {"M": {"m_in": {"M": {"txt_1": {"S": "kept"}}}}},
        "hits": {"N": "0"},
    })

    def bump(condition: str, type_name: str):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET hits = hits + :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}, ":t": {"S": type_name}},
            ReturnValues="UPDATED_NEW",
        )

    first = bump("attribute_type(blank, :t)", "M")
    assert first["Attributes"] == {"hits": {"N": "1"}}, (
        f"guard on the empty map returned {first.get('Attributes')!r}, expected hits 1"
    )
    second = bump("attribute_type(m_out.m_in, :t)", "M")
    assert second["Attributes"] == {"hits": {"N": "2"}}, (
        f"guard on the nested map returned {second.get('Attributes')!r}, expected hits 2"
    )

    got = _refusal(lambda: bump("attribute_type(m_out.m_in.txt_1, :t)", "M"))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_type M on a string inside the map answered {got!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert stored["hits"] == {"N": "2"}, (
        f"hits is {stored['hits']!r} after two guarded writes and one refused write"
    )
    assert stored["blank"] == {"M": {}}, f"the empty map was stored back as {stored['blank']!r}"
    assert stored["m_out"] == {"M": {"m_in": {"M": {"txt_1": {"S": "kept"}}}}}, (
        f"the nested map changed to {stored['m_out']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
