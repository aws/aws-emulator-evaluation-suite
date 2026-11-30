"""update-item-delete-subset-from-stored-string-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-delete-subset-from-stored-string-attribute-rejected"
GROUP = "expressions"
SERVICES = ["dynamodb"]

_TYPE_REFUSAL = (
    "ValidationException",
    "An operand in the update expression has an incorrect data type",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the listed not-found codes count as already gone."""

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
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; a success raises naming the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the DELETE action was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE path :subset is refused when the stored attribute is a String, even one equal to the
    subset's member, while the same subset deletes from a String Set; the String stays intact.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-delstr-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    key = {"id": {"S": "shelf"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "colour": {"S": "teal"}, "palette": {"SS": ["teal", "amber", "plum"]}},
    )
    subset = {":drop": {"SS": ["teal"]}}

    def read() -> dict:
        return ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]

    ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE palette :drop",
        ExpressionAttributeValues=subset,
    )
    palette = sorted(read()["palette"]["SS"])
    assert palette == ["amber", "plum"], f"DELETE palette ['teal'] left the String Set as {palette!r}"

    got = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="DELETE colour :drop",
        ExpressionAttributeValues=subset,
    ))
    assert got == _TYPE_REFUSAL, f"DELETE from a stored String gave {got!r}, expected {_TYPE_REFUSAL!r}"
    item = read()
    assert item.get("colour") == {"S": "teal"}, f"the refused DELETE left colour as {item.get('colour')!r}"
    assert sorted(item["palette"]["SS"]) == ["amber", "plum"], (
        f"the refused DELETE changed palette to {item['palette']!r}"
    )

    got_combined = _refusal(lambda: ddb.update_item(
        TableName=table, Key=key, UpdateExpression="SET touched = :t DELETE colour :drop",
        ExpressionAttributeValues={**subset, ":t": {"BOOL": True}},
    ))
    assert got_combined == _TYPE_REFUSAL, (
        f"SET plus DELETE from a stored String gave {got_combined!r}, expected {_TYPE_REFUSAL!r}"
    )
    after = read()
    assert "touched" not in after, f"the refused update still applied its SET action: {after.get('touched')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
