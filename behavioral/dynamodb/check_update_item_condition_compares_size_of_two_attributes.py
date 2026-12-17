"""update-item-condition-compares-size-of-two-attributes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-compares-size-of-two-attributes"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_CONDITION_FAILED = "The conditional request failed"


def _make_table(ddb, name: str) -> None:
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _await_active(ddb, name: str, budget_s: float = 120.0) -> None:
    """Poll DescribeTable until the table reports ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table {name} still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Both sides of an UpdateItem condition comparison may be size() of different attribute types
    (set count, list length, byte count, string length); each of = <> < <= > >= applies the write
    when true and refuses it when false, with < and > false at equal sizes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-szcmp-")
    _make_table(ddb, table)
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _await_active(ddb, table)

    key = {"pk": {"S": "shapes"}}
    ddb.put_item(TableName=table, Item={
        **key,
        "crew_ss": {"SS": ["ada", "bo", "cy"]},  # 3 members
        "steps_l": {"L": [{"N": "7"}, {"S": "seven"}]},  # 2 elements
        "raw_b": {"B": b"\x00\x01\x02"},  # 3 bytes
        "word_s": {"S": "wxyz"},  # 4 characters
        "applied": {"N": "0"},
    })

    def gated(condition: str):
        return ddb.update_item(
            TableName=table, Key=key, UpdateExpression="ADD applied :inc",
            ConditionExpression=condition,
            ExpressionAttributeValues={":inc": {"N": "1"}}, ReturnValues="UPDATED_NEW",
        )

    holding = [
        "size(crew_ss) = size(raw_b)",
        "size(word_s) <> size(raw_b)",
        "size(steps_l) < size(word_s)",
        "size(raw_b) <= size(crew_ss)",
        "size(crew_ss) > size(steps_l)",
        "size(word_s) >= size(crew_ss)",
    ]
    for n, condition in enumerate(holding, start=1):
        out = gated(condition)
        assert out["Attributes"] == {"applied": {"N": str(n)}}, (
            f"{condition!r} holds on the stored item and should apply ADD #{n}; got {out!r}"
        )

    refused = [
        "size(crew_ss) = size(steps_l)",
        "size(raw_b) <> size(crew_ss)",
        "size(crew_ss) < size(raw_b)",
        "size(word_s) <= size(raw_b)",
        "size(raw_b) > size(crew_ss)",
        "size(steps_l) >= size(raw_b)",
    ]
    for condition in refused:
        try:
            out = gated(condition)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            raise AssertionError(f"{condition!r} is false on the stored item but applied: {out!r}")
        assert got == ("ConditionalCheckFailedException", _CONDITION_FAILED), (
            f"{condition!r} is false on the stored item and answered {got!r}"
        )

    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final["applied"] == {"N": str(len(holding))}, (
        f"only the {len(holding)} holding comparisons may land; applied is {final['applied']!r}"
    )
    assert final["raw_b"] == {"B": b"\x00\x01\x02"} and final["word_s"] == {"S": "wxyz"}, (
        f"the compared attributes changed: raw_b={final['raw_b']!r} word_s={final['word_s']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
