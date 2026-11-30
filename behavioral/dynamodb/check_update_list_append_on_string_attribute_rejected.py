"""update-list-append-on-string-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-list-append-on-string-attribute-rejected"
GROUP = "update-expression-types"
SERVICES = ["dynamodb"]

_RUNTIME_TYPE_ERROR = "An operand in the update expression has an incorrect data type"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _wait_budget(ctx, floor_s: float = 30.0) -> int:
    """Waiter attempts at a 2 s delay that fit in the time the check has left."""
    left = ctx.time_left() or 300.0
    return max(int(floor_s // 2), int((left - 30.0) // 2))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """list_append whose path operand holds a String is refused at update time, in either operand
    order, and leaves the item as it was; once that attribute holds a List the same update appends.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-la-str-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop_table() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_budget(ctx)}
        )

    ctx.on_cleanup(_drop_table)
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _wait_budget(ctx)}
    )

    key = {"id": {"S": "note-7"}}
    stored = {**key, "label": {"S": "draft"}, "events": {"L": [{"S": "opened"}]}}
    ddb.put_item(TableName=table, Item=stored)
    extra = {":more": {"L": [{"S": "edited"}]}}

    # Legal neighbour: the same function on the attribute that holds a List.
    ok = ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET events = list_append(events, :more)",
        ExpressionAttributeValues=extra, ReturnValues="UPDATED_NEW",
    )
    grown = {"L": [{"S": "opened"}, {"S": "edited"}]}
    assert ok["Attributes"] == {"events": grown}, (
        f"list_append on a List attribute returned {ok['Attributes']!r}, expected events={grown!r}"
    )
    stored["events"] = grown

    for expression in ("SET label = list_append(label, :more)",
                       "SET label = list_append(:more, label)"):
        got = _refusal(lambda e=expression: ddb.update_item(
            TableName=table, Key=key, UpdateExpression=e, ExpressionAttributeValues=extra,
        ))
        assert got == ("ValidationException", _RUNTIME_TYPE_ERROR), (
            f"{expression!r} on a String attribute answered {got!r}, expected "
            f"{('ValidationException', _RUNTIME_TYPE_ERROR)!r}"
        )

    # A String value operand is refused by the expression parser, before the item is read.
    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET events = list_append(events, :word)",
        ExpressionAttributeValues={":word": {"S": "edited"}},
    ))
    parse_message = ("1 validation error detected: Invalid UpdateExpression: Incorrect operand "
                     "type for operator or function; operator or function: list_append, "
                     "operand type: S")
    assert got == ("ValidationException", parse_message), (
        f"list_append with a String value operand answered {got!r}, expected "
        f"{('ValidationException', parse_message)!r}"
    )

    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after == stored, f"refused updates changed the item: read {after!r}, expected {stored!r}"

    # Restore: give the attribute a List, then the refused update succeeds unchanged.
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET label = :start",
        ExpressionAttributeValues={":start": {"L": [{"S": "draft"}]}},
    )
    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET label = list_append(label, :more)",
        ExpressionAttributeValues=extra,
    )
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    want = {"L": [{"S": "draft"}, {"S": "edited"}]}
    assert final.get("label") == want, (
        f"after label became a List, list_append left it {final.get('label')!r}, expected {want!r}"
    )
    assert final.get("events") == grown, (
        f"events changed to {final.get('events')!r} by updates that did not name it; "
        f"expected {grown!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
