"""condition-between-number-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-between-number-set-operand-rejected"
GROUP = "condition-expression-types"
SERVICES = ["dynamodb"]


def _refused(call):
    """The (Code, Message) pair a refused call raises; raises itself if the call goes through."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _attempts(ctx) -> int:
    """How many 2 s waiter polls the remaining check time allows, never fewer than 15."""
    remaining = ctx.time_left() or 300.0
    return max(15, int((remaining - 30.0) / 2))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Number Set bound in a ConditionExpression BETWEEN is refused before evaluation, while a
    stored Number Set compared against Number bounds only makes the condition false.
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-btw-ns-")
    ddb.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _remove() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx)}
        )

    ctx.on_cleanup(_remove)
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx)}
    )

    key = {"sku": {"S": "bolt-m8"}}
    ddb.put_item(TableName=name, Item={**key, "qty": {"N": "40"}, "sizes": {"NS": ["8", "10"]}})
    numeric = {":inc": {"N": "1"}, ":lo": {"N": "5"}, ":hi": {"N": "50"}}

    def bump(condition, values):
        return ddb.update_item(
            TableName=name, Key=key, UpdateExpression="ADD audits :inc",
            ConditionExpression=condition, ExpressionAttributeValues=values,
        )

    # Legal neighbour: Number attribute between Number bounds holds, so the update applies.
    bump("qty BETWEEN :lo AND :hi", numeric)

    got = _refused(lambda: bump(
        "qty BETWEEN :lo AND :hi",
        {":inc": {"N": "1"}, ":lo": {"NS": ["5"]}, ":hi": {"NS": ["50"]}},
    ))
    parse_error = ("1 validation error detected: Invalid ConditionExpression: Incorrect operand "
                   "type for operator or function; operator or function: BETWEEN, operand type: NS")
    assert got == ("ValidationException", parse_error), (
        f"BETWEEN with Number Set bounds answered {got!r}, expected "
        f"{('ValidationException', parse_error)!r}"
    )

    got = _refused(lambda: bump("sizes BETWEEN :lo AND :hi", numeric))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"BETWEEN on a stored Number Set with Number bounds answered {got!r}, expected the "
        f"condition to evaluate false"
    )

    seen = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert seen.get("audits") == {"N": "1"}, (
        f"audits is {seen.get('audits')!r} after one applied and two refused updates, "
        f"expected {{'N': '1'}}"
    )
    assert sorted(seen.get("sizes", {}).get("NS", [])) == ["10", "8"], (
        f"the stored Number Set changed to {seen.get('sizes')!r}, expected {{8, 10}}"
    )

    # Restore: once the attribute is a Number in range, the identical conditional update applies.
    ddb.update_item(
        TableName=name, Key=key, UpdateExpression="SET sizes = :n",
        ExpressionAttributeValues={":n": {"N": "10"}},
    )
    bump("sizes BETWEEN :lo AND :hi", numeric)
    final = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert final.get("audits") == {"N": "2"} and final.get("sizes") == {"N": "10"}, (
        f"after sizes became the Number 10, read audits={final.get('audits')!r} "
        f"sizes={final.get('sizes')!r}, expected audits 2 and sizes 10"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
