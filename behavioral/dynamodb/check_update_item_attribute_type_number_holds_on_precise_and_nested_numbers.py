"""update-item-attribute-type-number-holds-on-precise-and-nested-numbers."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-number-holds-on-precise-and-nested-numbers"
GROUP = "condition-expression"
SERVICES = ["dynamodb"]

# 38 significant digits, the most a DynamoDB number keeps.
_WIDE = "12345678901234567890123456789012345678"
_WIDE_PLUS_ONE = "12345678901234567890123456789012345679"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused but was applied: {reply!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_type(path, N) holds on a 38-digit number, a map member and a list element, so a
    guarded ADD keeps full precision; on a numeric-looking String or a number set it is false.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-atnum-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=table: _drop_table(ddb, n), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"pk": {"S": "meter"}}
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "wide": {"N": _WIDE},
            "gauge": {"M": {"lvl": {"N": "-0.5"}}},
            "samples": {"L": [{"N": "7"}, {"S": "x"}]},
            "code": {"S": "7"},
            "lots": {"NS": ["1", "2"]},
        },
    )
    num = {":t": {"S": "N"}}

    applied = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD wide :one",
        ConditionExpression=(
            "attribute_type(wide, :t) AND attribute_type(gauge.lvl, :t) "
            "AND attribute_type(samples[0], :t)"
        ),
        ExpressionAttributeValues={":one": {"N": "1"}, **num},
        ReturnValues="UPDATED_NEW",
    )
    assert applied["Attributes"] == {"wide": {"N": _WIDE_PLUS_ONE}}, (
        f"the N-guarded ADD returned {applied['Attributes']!r}, expected {_WIDE_PLUS_ONE!r}"
    )

    for path in ("code", "lots", "samples", "samples[1]", "gauge"):
        got = _refusal(lambda p=path: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD wide :one",
            ConditionExpression=f"attribute_type({p}, :t)",
            ExpressionAttributeValues={":one": {"N": "1"}, **num},
        ))
        assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
            f"attribute_type({path}, N) on a non-number answered {got!r}"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["wide"] == {"N": _WIDE_PLUS_ONE}, (
        f"only the guarded ADD should have applied; wide is {final['wide']!r}"
    )
    assert final["code"] == {"S": "7"} and sorted(final["lots"]["NS"]) == ["1", "2"], (
        f"the non-number attributes changed: code={final['code']!r} lots={final['lots']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
