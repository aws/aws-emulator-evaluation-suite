"""legacy-attribute-updates-add-list-onto-stored-boolean-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-attribute-updates-add-list-onto-stored-boolean-rejected"
GROUP = "legacy-attribute-updates-types"
SERVICES = ["dynamodb"]

_TYPE_MISMATCH = "Type mismatch for attribute to update"


def _poll_attempts(ctx) -> int:
    """Waiter attempts at 2 s each that fit the check's remaining time, at least 15."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(15, int((left - 40.0) / 2))


def _refusal(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a call that is accepted fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _drop_table(ctx, ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legacy AttributeUpdates ADD of a List value onto a stored Boolean is refused and the
    item keeps every value, while the same ADD onto a stored List appends the element.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/LegacyConditionalParameters.AttributeUpdates.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-auaddl-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ctx, ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _poll_attempts(ctx)}
    )

    key = {"pk": {"S": "switchboard"}}
    stored = {**key, "armed": {"BOOL": False}, "events": {"L": [{"S": "boot"}]}}
    ddb.put_item(TableName=table, Item=stored)
    tail = {"L": [{"S": "toggle"}]}

    code, message = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"armed": {"Action": "ADD", "Value": tail}},
    ))
    assert (code, message) == ("ValidationException", _TYPE_MISMATCH), (
        f"legacy ADD of a List onto the stored Boolean answered {code!r} {message!r}, "
        f"expected ValidationException {_TYPE_MISMATCH!r}"
    )

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal == stored, (
        f"the refused ADD changed the item to {after_refusal!r}, expected {stored!r}"
    )

    applied = ddb.update_item(
        TableName=table, Key=key,
        AttributeUpdates={"events": {"Action": "ADD", "Value": tail}},
        ReturnValues="UPDATED_NEW",
    )
    grown = {"L": [{"S": "boot"}, {"S": "toggle"}]}
    assert applied.get("Attributes") == {"events": grown}, (
        f"legacy ADD of a List onto the stored List returned {applied.get('Attributes')!r}, "
        f"expected {{'events': {grown!r}}}"
    )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    expected = {**key, "armed": {"BOOL": False}, "events": grown}
    assert final == expected, f"a consistent read returned {final!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
