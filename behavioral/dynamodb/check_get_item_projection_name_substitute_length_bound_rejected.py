"""get-item-projection-name-substitute-length-bound-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-item-projection-name-substitute-length-bound-rejected"
GROUP = "validation"
SERVICES = ["dynamodb"]

_MAX_NAME = 65535


def _refusal(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {str(answer)[:300]!r}")


def _drop_table(ddb, table: str):
    def undo() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
        )

    return undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetItem projects an attribute through a name substitute whose value is 65535 characters,
    and refuses the read when the substitute's value is 65536 characters long.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Constraints.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-gipn-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    widest = "g" * _MAX_NAME
    key = {"pk": {"S": "projected-row"}}
    stored = {**key, widest: {"S": "behind-the-widest-name"}, "other": {"N": "17"}}
    ddb.put_item(TableName=table, Item=stored)

    projected = ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True,
        ProjectionExpression="#w", ExpressionAttributeNames={"#w": widest},
    ).get("Item")
    assert projected == {widest: {"S": "behind-the-widest-name"}}, (
        f"projecting the {_MAX_NAME}-character name should return only that attribute; got "
        f"attributes of name lengths {sorted(len(n) for n in (projected or {}))!r}"
    )

    over = widest + "g"
    got = _refusal(lambda: ddb.get_item(
        TableName=table, Key=key, ConsistentRead=True,
        ProjectionExpression="#w", ExpressionAttributeNames={"#w": over},
    ))
    want = (
        "ValidationException",
        f"Attribute name is too large, must be less than {_MAX_NAME + 1} bytes for key #w",
    )
    assert got == want, f"a {len(over)}-character substitute value gave {got!r}, expected {want!r}"

    whole = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert whole == stored, (
        f"the item should read back whole after the refused read; got attribute name lengths "
        f"{sorted(len(n) for n in (whole or {}))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
