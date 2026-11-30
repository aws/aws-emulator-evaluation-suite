"""update-item-condition-contains-on-number-attribute-fails-the-write."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-contains-on-number-attribute-fails-the-write"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

_FAILED = ("ConditionalCheckFailedException", "The conditional request failed")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _canon(item):
    """The item with set members sorted, since DynamoDB returns sets in no fixed order."""
    if item is None:
        return None
    return {k: {t: sorted(v) if t in ("NS", "SS", "BS") else v for t, v in av.items()}
            for k, av in item.items()}


def _refusal(fn) -> tuple[str, str, dict]:
    """(code, message, returned old item) of the refusal ``fn`` raises; a success raises."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("Item", {})
    raise AssertionError(f"the conditional update was applied, response {out!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """contains() over a Number attribute or an absent one never holds, not even for the equal
    number, so UpdateItem fails its condition and the item stays put; an NS member matches.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-numcontains-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    key = {"pk": {"S": "order-17"}}
    stored = {**key, "qty": {"N": "1234"}, "lots": {"NS": ["1234", "7"]}, "rev": {"N": "0"}}
    ddb.put_item(TableName=table, Item=stored)
    stored = _canon(stored)

    def bump(path: str, operand: dict):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression="SET rev = rev + :one",
            ConditionExpression="contains(#p, :probe)",
            ExpressionAttributeNames={"#p": path},
            ExpressionAttributeValues={":one": {"N": "1"}, ":probe": operand},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    def read() -> dict:
        return _canon(ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item"))

    for label, path, operand in (("a digit run", "qty", {"N": "23"}),
                                 ("the equal number", "qty", {"N": "1234"}),
                                 ("a digit string", "qty", {"S": "23"}),
                                 ("an absent attribute", "weight", {"N": "1234"})):
        code, message, old = _refusal(lambda p=path, o=operand: bump(p, o))
        assert (code, message) == _FAILED, (
            f"contains({path}, {label}) answered {code!r} / {message!r}"
        )
        assert _canon(old) == stored, f"the failed condition on {label} returned old item {old!r}"
        now = read()
        assert now == stored, f"the failed condition on {label} still changed the item to {now!r}"

    applied = bump("lots", {"N": "1234"})
    assert applied.get("Attributes") is None, (
        f"ReturnValues NONE still returned attributes {applied.get('Attributes')!r}"
    )
    after = read()
    assert after == {**stored, "rev": {"N": "1"}}, (
        f"contains(lots, 1234) on an NS holding 1234 left the item as {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
