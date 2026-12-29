"""update-item-set-expression-name-over-65535-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-set-expression-name-over-65535-characters-rejected"
GROUP = "validation"
SERVICES = ["dynamodb"]

_NAME_CEILING = 65535


def _refused(op) -> tuple[str, str]:
    """Run ``op`` and return its error's code and message; raise if it was accepted."""
    try:
        accepted = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused; it returned {str(accepted)[:300]!r}")


def _remove_table(ddb, table: str):
    def remove() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
        )

    return remove


def _lengths(item: dict | None) -> list[int]:
    return sorted(len(n) for n in (item or {}))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An UpdateItem SET through a name substitute of 65535 characters writes that attribute; one
    of 65536 characters is refused and the stored item stays exactly as it was.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-uisn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "ledger"}}
    ddb.put_item(TableName=table, Item={**key, "balance": {"N": "100"}})

    ceiling_name = "u" * _NAME_CEILING
    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #n = :v, balance = balance + :d",
        ExpressionAttributeNames={"#n": ceiling_name},
        ExpressionAttributeValues={":v": {"S": "written"}, ":d": {"N": "5"}},
    )
    after_ok = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    expect_ok = {**key, "balance": {"N": "105"}, ceiling_name: {"S": "written"}}
    assert after_ok == expect_ok, (
        f"the {_NAME_CEILING}-character SET should add that attribute and bump balance to 105; "
        f"read name lengths {_lengths(after_ok)!r}, balance {(after_ok or {}).get('balance')!r}"
    )

    too_long = ceiling_name + "u"
    got = _refused(lambda: ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression="SET #n = :v, balance = balance + :d",
        ExpressionAttributeNames={"#n": too_long},
        ExpressionAttributeValues={":v": {"S": "never"}, ":d": {"N": "5"}},
    ))
    want = (
        "ValidationException",
        "1 validation error detected: "
        f"Attribute name is too large, must be less than {_NAME_CEILING + 1} bytes for key #n",
    )
    assert got == want, f"a {len(too_long)}-character substitute gave {got!r}, expected {want!r}"

    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after_refusal == expect_ok, (
        f"the refused update must change nothing, balance included; read name lengths "
        f"{_lengths(after_refusal)!r}, balance {(after_refusal or {}).get('balance')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
