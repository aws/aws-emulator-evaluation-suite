"""partiql-update-where-begins-with-map-parameter-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-begins-with-map-parameter-rejected"
GROUP = "condition-expression-grammar"
SERVICES = ["dynamodb"]


def _failure(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a statement that runs fails."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {reply!r}")


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose WHERE begins_with takes a Map parameter is refused with
    ValidationException and changes nothing; a String parameter runs the same UPDATE.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-qlbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"pk": {"S": "shelf-12"}}
    seeded = {**key, "title": {"S": "copper-kettle"}, "count": {"N": "3"}}
    ddb.put_item(TableName=table, Item=seeded)
    statement = f'UPDATE "{table}" SET "count" = ? WHERE pk = ? AND begins_with(title, ?)'

    def restock(prefix: dict):
        return ddb.execute_statement(
            Statement=statement,
            Parameters=[{"N": "8"}, key["pk"], prefix],
        )

    got = _failure(lambda: restock({"M": {"head": {"S": "copper"}}}))
    assert got == (
        "ValidationException",
        "Incorrect operand type for operator or function; "
        "operator or function: begins_with, operand type: M",
    ), (
        f"a Map parameter to begins_with in a PartiQL UPDATE answered {got!r}"
    )
    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert kept == seeded, f"the refused UPDATE changed the item to {kept!r}"

    # The legal neighbour: a String parameter the title starts with lets the UPDATE apply.
    restock({"S": "copper"})
    updated = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert updated == {**seeded, "count": {"N": "8"}}, (
        f"the String-parameter UPDATE left the item as {updated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
