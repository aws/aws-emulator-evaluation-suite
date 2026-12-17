"""transact-condition-check-ordering-comparator-on-list-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-condition-check-ordering-comparator-on-list-attribute-rejected"
GROUP = "transactions"
SERVICES = ["dynamodb"]


def _operand_refusal(op: str) -> tuple[str, str]:
    return (
        "ValidationException",
        "Invalid ConditionExpression: Incorrect operand type for operator or function; "
        f"operator or function: {op}, operand type: L",
    )


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the transaction was expected to be refused but it committed: {answer!r}")


def _gone_on_not_found(undo):
    """Cleanup that runs ``undo``; only ResourceNotFoundException means already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A TransactWriteItems ConditionCheck ordering a stored list against a list value is refused
    for its operand type and commits none of the transaction's Put; a size() bound on the same
    list lets the identical transaction commit.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-txlst-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "shelf", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "shelf", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_on_not_found(lambda: _drop_table(ddb, table)))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    guard_key = {"shelf": {"S": "aisle-3"}}
    bins = {"L": [{"N": "4"}, {"N": "9"}]}
    ddb.put_item(TableName=table, Item={**guard_key, "bins": bins})
    new_key = {"shelf": {"S": "aisle-4"}}
    new_item = {**new_key, "bins": {"L": []}}

    def transact(condition: str, values: dict):
        return ddb.transact_write_items(TransactItems=[
            {"ConditionCheck": {
                "TableName": table, "Key": guard_key,
                "ConditionExpression": condition, "ExpressionAttributeValues": values,
            }},
            {"Put": {"TableName": table, "Item": new_item}},
        ])

    def read(key):
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")

    for op in ("<", ">="):
        got = _refusal(lambda op=op: transact(f"bins {op} :other", {":other": {"L": [{"N": "5"}]}}))
        assert got == _operand_refusal(op), (
            f"ConditionCheck 'bins {op} :other' with a list value answered {got!r}, "
            f"expected {_operand_refusal(op)!r}"
        )
        absent = read(new_key)
        assert absent is None, f"after the refused transaction ({op}) the Put's item exists: {absent!r}"

    transact("size(bins) < :cap", {":cap": {"N": "3"}})
    written = read(new_key)
    assert written == new_item, f"the committed transaction wrote {written!r}, expected {new_item!r}"
    guard = read(guard_key)
    assert guard == {**guard_key, "bins": bins}, f"the checked item changed to {guard!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
