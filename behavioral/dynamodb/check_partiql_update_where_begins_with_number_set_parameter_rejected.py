"""partiql-update-where-begins-with-number-set-parameter-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-where-begins-with-number-set-parameter-rejected"
GROUP = "partiql-conditional-writes"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the statement was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE whose begins_with takes a Number Set parameter is refused with
    ValidationException; on a stored Number Set the condition is false, and on a String it applies.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-functions.beginswith.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ql-reference.update.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-pqbw-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    sku = {"S": "bolt-m12"}
    stored = {"sku": sku, "label": {"S": "12-hex-zinc"}, "widths": {"NS": ["8", "12"]},
              "state": {"S": "draft"}}
    ddb.put_item(TableName=table, Item=stored)

    def promote(path: str, prefix: dict, state: str):
        return ddb.execute_statement(
            Statement=(
                f'UPDATE "{table}" SET "state" = ? '
                f'WHERE "sku" = ? AND begins_with("{path}", ?)'
            ),
            Parameters=[{"S": state}, sku, prefix],
        )

    got = _refusal(lambda: promote("label", {"NS": ["12"]}, "set-prefix"))
    assert got == (
        "ValidationException",
        "Incorrect operand type for operator or function; operator or function: begins_with, "
        "operand type: NS",
    ), f"begins_with with a Number Set parameter answered {got!r}"
    after_refusal = ddb.get_item(TableName=table, Key={"sku": sku}, ConsistentRead=True)["Item"]
    assert after_refusal == stored, (
        f"the refused statement changed the item to {after_refusal!r}"
    )

    on_set = _refusal(lambda: promote("widths", {"S": "1"}, "on-set"))
    assert on_set == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"begins_with on a stored Number Set with a String prefix answered {on_set!r}"
    )

    # The legal neighbour: the same statement with a String prefix of the String attribute.
    promote("label", {"S": "12-hex"}, "live")
    item = ddb.get_item(TableName=table, Key={"sku": sku}, ConsistentRead=True)["Item"]
    assert item == {**stored, "state": {"S": "live"}}, (
        f"the String-prefix UPDATE left {item!r}, expected only state changed to 'live'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
