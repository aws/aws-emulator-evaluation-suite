"""update-set-nested-path-under-stored-binary-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-set-nested-path-under-stored-binary-rejected"
GROUP = "update-expression-paths"
SERVICES = ["dynamodb"]

INVALID_PATH = "The document path provided in the update expression is invalid for update"


def _rejection(fn):
    """(code, message) from the ClientError ``fn`` raises; raises itself when ``fn`` succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"update unexpectedly succeeded: {got!r}")


def _delete_and_wait(ddb, table_name):
    try:
        ddb.delete_table(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SET through a dotted path whose parent is stored as binary is refused as an invalid
    document path and leaves the item unchanged; the same path under a stored map is set."""
    ddb = ctx.client("dynamodb")
    table_name = ctx.unique_name("sim2real-binpath-")
    ddb.create_table(
        TableName=table_name,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_and_wait(ddb, table_name))
    ddb.get_waiter("table_exists").wait(
        TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    key = {"doc": {"S": "scan-0031"}}
    payload = b"\x89PNG\x00\x10"
    ddb.put_item(
        TableName=table_name,
        Item={**key, "thumb_img": {"B": payload}, "doc_meta": {"M": {"pages": {"N": "2"}}}},
    )

    literal = _rejection(lambda: ddb.update_item(
        TableName=table_name, Key=key,
        UpdateExpression="SET thumb_img.pic_kind = :fmt",
        ExpressionAttributeValues={":fmt": {"S": "png"}},
    ))
    assert literal == ("ValidationException", INVALID_PATH), (
        f"SET thumb_img.pic_kind on binary answered {literal!r}"
    )

    named = _rejection(lambda: ddb.update_item(
        TableName=table_name, Key=key,
        UpdateExpression="SET #t.#f = :fmt, seen_at = :fmt",
        ExpressionAttributeNames={"#t": "thumb_img", "#f": "pic_kind"},
        ExpressionAttributeValues={":fmt": {"S": "png"}},
    ))
    assert named == ("ValidationException", INVALID_PATH), (
        f"SET #t.#f on binary answered {named!r}"
    )

    before = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]
    stored = {**key, "thumb_img": {"B": payload}, "doc_meta": {"M": {"pages": {"N": "2"}}}}
    assert before == stored, f"the refused updates changed the item to {before!r}"

    ddb.update_item(
        TableName=table_name, Key=key,
        UpdateExpression="SET doc_meta.pic_kind = :fmt",
        ExpressionAttributeValues={":fmt": {"S": "png"}},
    )
    after = ddb.get_item(TableName=table_name, Key=key, ConsistentRead=True)["Item"]
    assert after["doc_meta"] == {"M": {"pages": {"N": "2"}, "pic_kind": {"S": "png"}}}, (
        f"SET doc_meta.pic_kind under a map gave {after['doc_meta']!r}"
    )
    assert after["thumb_img"] == {"B": payload}, f"the binary became {after['thumb_img']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
