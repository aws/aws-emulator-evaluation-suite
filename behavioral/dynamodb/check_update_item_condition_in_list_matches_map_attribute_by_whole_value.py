"""update-item-condition-in-list-matches-map-attribute-by-whole-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-in-list-matches-map-attribute-by-whole-value"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]


def _await_active(ddb, ctx, table: str) -> None:
    """Read the table status until ACTIVE, within what is left of the check's time."""
    remaining = ctx.time_left()
    budget = max(20.0, (remaining if remaining is not None else 180.0) - 40.0)
    stop_at = time.monotonic() + budget
    while True:
        state = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"table still {state!r} after {budget:.0f}s")
        time.sleep(2)


def _remove_table(ddb, table: str):
    """A teardown deleting ``table``; any code but ResourceNotFoundException raises."""

    def go() -> None:
        try:
            ddb.delete_table(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _expect_refused(call) -> tuple:
    """The (code, message) pair a refused ``call`` carries; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"IN condition was satisfied when no list member should equal the map: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """`path IN (...)` on a Map attribute compares whole maps: a member with the same entries in
    another key order admits UpdateItem, while one differing in a value or an extra key does not.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-inmap-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remove_table(ddb, table))
    _await_active(ddb, ctx, table)

    key = {"id": {"S": "parcel"}}
    box = {"width": {"N": "4"}, "depth": {"N": "9"}, "label": {"S": "fragile"}}
    ddb.put_item(TableName=table, Item={**key, "size": {"M": box}, "rev": {"N": "0"}})

    def item() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    def mark(rev: str, *maps: dict):
        refs = [f":m{n}" for n in range(len(maps))]
        values = {r: {"M": m} for r, m in zip(refs, maps)}
        values[":r"] = {"N": rev}
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET rev = :r",
            ConditionExpression=f"#sz IN ({', '.join(refs)})",
            ExpressionAttributeNames={"#sz": "size"},
            ExpressionAttributeValues=values,
        )

    other_value = {"width": {"N": "4"}, "depth": {"N": "8"}, "label": {"S": "fragile"}}
    extra_key = {**box, "lid": {"BOOL": True}}
    reordered = {"label": {"S": "fragile"}, "depth": {"N": "9"}, "width": {"N": "4"}}

    mark("1", other_value, reordered)
    first = item()
    assert first["rev"] == {"N": "1"}, (
        f"IN with an equal map in another key order left rev at {first.get('rev')!r}"
    )
    assert first["size"] == {"M": box}, f"the compared map changed to {first.get('size')!r}"

    # Neighbour: one map differs in a single value, the other carries one key more.
    got = _expect_refused(lambda: mark("2", other_value, extra_key))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"IN over unequal maps answered {got!r}"
    )
    second = item()
    assert second["rev"] == {"N": "1"}, f"a refused IN still moved rev to {second.get('rev')!r}"

    # A map holding a subset of the entries is not equal either.
    subset = {"width": {"N": "4"}, "depth": {"N": "9"}}
    got = _expect_refused(lambda: mark("3", subset))
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"IN over a map with one entry fewer answered {got!r}"
    )
    third = item()
    assert third["rev"] == {"N": "1"}, f"the subset map still moved rev to {third.get('rev')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
