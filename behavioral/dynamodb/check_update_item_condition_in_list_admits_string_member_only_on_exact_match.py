"""update-item-condition-in-list-admits-string-member-only-on-exact-match."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-in-list-admits-string-member-only-on-exact-match"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _table_ready(ddb, ctx, name: str) -> None:
    """Poll DescribeTable until the table is ACTIVE, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = max(20.0, (left if left is not None else 180.0) - 40.0)
    deadline = time.monotonic() + budget
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE in {budget:.0f}s; last status {status!r}")
        time.sleep(2)


def _drop_table(ddb, name: str):
    """Cleanup that deletes the table; only ResourceNotFoundException counts as already gone."""

    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the conditional update was accepted but should not be: {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ConditionExpression `path IN (...)` on a String attribute admits the update when one
    list member equals the stored string exactly; a list of only case or prefix variants does not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-ddb-instr-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop_table(ddb, name))
    _table_ready(ddb, ctx, name)

    key = {"sku": {"S": "widget-7"}}
    ddb.put_item(TableName=name, Item={**key, "shade": {"S": "teal"}, "stage": {"N": "0"}})

    def stored() -> dict:
        return ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]

    def bump(stage: str, candidates: list[str]):
        placeholders = [f":c{i}" for i in range(len(candidates))]
        values = {p: {"S": v} for p, v in zip(placeholders, candidates)}
        values[":st"] = {"N": stage}
        return ddb.update_item(
            TableName=name,
            Key=key,
            UpdateExpression="SET stage = :st",
            ConditionExpression=f"shade IN ({', '.join(placeholders)})",
            ExpressionAttributeValues=values,
            ReturnValues="UPDATED_NEW",
        )

    # The stored value sits in the middle of the list, so the match is not on the first member.
    applied = bump("1", ["crimson", "teal", "amber"])
    assert applied.get("Attributes") == {"stage": {"N": "1"}}, (
        f"UPDATED_NEW after an admitted IN condition was {applied.get('Attributes')!r}"
    )
    after = stored()
    assert after["stage"] == {"N": "1"} and after["shade"] == {"S": "teal"}, (
        f"item after the admitted update was {after!r}, expected stage 1 and shade 'teal'"
    )

    # Neighbour: every member differs from 'teal' only by case, a prefix or an extension.
    got = _refusal(lambda: bump("2", ["Teal", "tea", "teals"]))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"IN over near-miss strings answered {got!r}"
    )
    unchanged = stored()
    assert unchanged["stage"] == {"N": "1"}, (
        f"a refused IN condition still changed stage to {unchanged.get('stage')!r}"
    )

    # A single-member list holding the exact value is admitted again.
    bump("3", ["teal"])
    final = stored()
    assert final["stage"] == {"N": "3"}, f"single-member IN list left stage at {final.get('stage')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
