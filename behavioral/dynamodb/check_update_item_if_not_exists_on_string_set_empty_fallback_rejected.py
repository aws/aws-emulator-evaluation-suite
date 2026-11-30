"""update-item-if-not-exists-on-string-set-empty-fallback-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-if-not-exists-on-string-set-empty-fallback-rejected"
GROUP = "update-expressions"
SERVICES = ["dynamodb"]


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Cleanup that runs ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _labels(ddb, table):
    got = ddb.get_item(TableName=table, Key={"pk": {"S": "tagged"}}, ConsistentRead=True)
    assert "Item" in got, f"GetItem found no item under the written key: {got!r}"
    return got["Item"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """if_not_exists on a stored String Set evaluates to that set and seeds an absent one, but an
    empty-set fallback is refused even though the stored set makes it unused, and nothing changes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ine-ss-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "tagged"}, "labels": {"SS": ["red", "blue"]}, "rev": {"N": "0"}},
    )

    # Legal neighbour: a non-empty fallback, where the stored set wins and the absent one is seeded.
    ddb.update_item(
        TableName=table,
        Key={"pk": {"S": "tagged"}},
        UpdateExpression=(
            "SET labels = if_not_exists(labels, :fb), spare = if_not_exists(spare, :fb), "
            "rev = rev + :one"
        ),
        ExpressionAttributeValues={":fb": {"SS": ["green"]}, ":one": {"N": "1"}},
    )
    item = _labels(ddb, table)
    assert set(item.get("labels", {}).get("SS", [])) == {"red", "blue"} and set(item["labels"]) == {"SS"}, (
        f"if_not_exists must keep the stored String Set {{red, blue}}, item became {item!r}"
    )
    assert item.get("spare") == {"SS": ["green"]}, (
        f"if_not_exists on an absent attribute must store the fallback set {{green}}, got {item!r}"
    )
    assert item.get("rev") == {"N": "1"}, f"the accepted update must bump rev to 1, got {item!r}"

    got = _refusal(
        lambda: ddb.update_item(
            TableName=table,
            Key={"pk": {"S": "tagged"}},
            UpdateExpression="SET labels = if_not_exists(labels, :empty), rev = rev + :one",
            ExpressionAttributeValues={":empty": {"SS": []}, ":one": {"N": "1"}},
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: One or more parameter values were invalid: "
        "An string set  may not be empty",
    ), f"an empty String Set fallback must be refused with its validation message, got {got!r}"

    after = _labels(ddb, table)
    assert after == item, (
        f"the refused update must leave the item exactly as before, {item!r} became {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
