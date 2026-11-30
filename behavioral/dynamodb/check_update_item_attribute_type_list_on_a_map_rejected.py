"""update-item-attribute-type-list-on-a-map-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-type-list-on-a-map-rejected"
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


def _guarded_tag(ddb, table: str, key: dict, path: str, names: dict, type_name: str, label: str):
    """UpdateItem setting ``label`` on the item under attribute_type(path, type_name)."""
    return ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="SET #label = :label",
        ConditionExpression=f"attribute_type({path}, :t)",
        ExpressionAttributeNames={**names, "#label": "label"},
        ExpressionAttributeValues={":t": {"S": type_name}, ":label": {"S": label}},
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """attribute_type with type L on a map attribute, even an empty one, refuses the update and
    leaves the item as it was; type M on the same map, and on a nested map path, applies.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-maptype-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    _until_active(ddb, ctx, table)

    key = {"id": {"S": "profile-7"}}
    ddb.put_item(
        TableName=table,
        Item={**key, "empty": {"M": {}}, "settings": {"M": {"ui": {"M": {"theme": {"S": "dark"}}}}}},
    )
    top = {"#m": "empty"}

    _guarded_tag(ddb, table, key, "#m", top, "M", "first")
    after_control = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_control.get("label") == {"S": "first"}, (
        f"attribute_type M on an empty map left label at {after_control.get('label')!r}, "
        "expected 'first'"
    )

    try:
        out = _guarded_tag(ddb, table, key, "#m", top, "L", "second")
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"attribute_type L on a map attribute was applied: {out!r}")
    assert got == (_CCF, _CCF_MESSAGE), (
        f"attribute_type L on a map attribute gave {got!r}, expected {(_CCF, _CCF_MESSAGE)!r}"
    )
    after_refusal = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert after_refusal == after_control, (
        f"the refused update changed the item to {after_refusal!r}, expected {after_control!r}"
    )

    _guarded_tag(ddb, table, key, "#s.#ui", {"#s": "settings", "#ui": "ui"}, "M", "third")
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert final.get("label") == {"S": "third"}, (
        f"attribute_type M on the nested map path settings.ui left label at "
        f"{final.get('label')!r}, expected 'third'"
    )
    assert final.get("empty") == {"M": {}}, (
        f"the empty map attribute reads {final.get('empty')!r} after the updates, expected {{}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
