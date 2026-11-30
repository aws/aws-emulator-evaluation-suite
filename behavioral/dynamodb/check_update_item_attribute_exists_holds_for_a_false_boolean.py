"""update-item-attribute-exists-holds-for-a-false-boolean."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-for-a-false-boolean"
GROUP = "conditions"
SERVICES = ["dynamodb"]

_CCF = "ConditionalCheckFailedException"
_CCF_MESSAGE = "The conditional request failed"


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


def _until_active(ddb, ctx, table: str) -> None:
    """Read DescribeTable until the new table reports ACTIVE, within the check's time."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300.0) - 60.0)
    status = None
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE; last status {status!r}")


def _refusal(fn) -> dict:
    """The ClientError response ``fn`` raises; a success fails, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the conditional update was applied, but should be refused: {out!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_exists is true for a BOOL attribute holding false: existence, not truthiness, so
    the guarded update applies, while the same guard on an absent name refuses and changes nothing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-boolexists-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "switch-1"}}
    ddb.put_item(TableName=table, Item={**key, "enabled": {"BOOL": False}, "rev": {"N": "1"}})

    applied = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #rev = #rev + :one",
        ConditionExpression="attribute_exists(#flag)",
        ExpressionAttributeNames={"#rev": "rev", "#flag": "enabled"},
        ExpressionAttributeValues={":one": {"N": "1"}},
        ReturnValues="UPDATED_NEW",
    )
    assert applied.get("Attributes") == {"rev": {"N": "2"}}, (
        f"attribute_exists on a BOOL false attribute returned {applied.get('Attributes')!r}, "
        "expected the update to apply with rev 2"
    )

    refused = _refusal(
        lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET #rev = #rev + :one",
            ConditionExpression="attribute_exists(#flag)",
            ExpressionAttributeNames={"#rev": "rev", "#flag": "archived"},
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )
    )
    err = refused["Error"]
    assert (err.get("Code"), err.get("Message")) == (_CCF, _CCF_MESSAGE), (
        f"attribute_exists on an absent attribute gave {err!r}, expected {(_CCF, _CCF_MESSAGE)!r}"
    )
    expected_old = {**key, "enabled": {"BOOL": False}, "rev": {"N": "2"}}
    assert refused.get("Item") == expected_old, (
        f"the refusal returned old item {refused.get('Item')!r}, expected {expected_old!r}"
    )

    stored = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert stored == expected_old, (
        f"after one applied and one refused update the item reads {stored!r}, "
        f"expected {expected_old!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
