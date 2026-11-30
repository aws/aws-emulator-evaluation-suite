"""update-item-condition-size-counts-binary-set-members-and-rejects-byte-count."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-condition-size-counts-binary-set-members-and-rejects-byte-count"
GROUP = "condition-expressions"
SERVICES = ["dynamodb"]

_CONDITION = "size(#blobs) = :want"
_REFUSED = "The conditional request failed"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message, response)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response
    raise AssertionError(f"expected a refusal, but the update succeeded: {result!r}")


def _attempts(ctx, delay_s: int) -> int:
    return max(10, int(min(_time_left(ctx), 240) // delay_s))


def _drop_table(ctx, ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx, 2)}
    )


def _stored(ddb, table: str, key: dict) -> dict:
    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert item is not None, f"item {key!r} is missing from the table"
    return item


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """size() of a binary set in an UpdateItem condition is its member count, never its byte total,
    and it follows an ADD that merges a duplicate; a condition holding the byte total or a stale
    count is refused with the item unchanged.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-bsize-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ctx, ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": _attempts(ctx, 2)}
    )

    key = {"id": {"S": "row-1"}}
    # Two members whose bytes total four: a byte count and a member count disagree.
    ddb.put_item(
        TableName=table,
        Item={**key, "blobs": {"BS": [b"\x01\x02\x03", b"\x04"]}, "hits": {"N": "0"}},
    )

    def bump(want: int, hits: int):
        return lambda: ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET hits = :hits",
            ConditionExpression=_CONDITION,
            ExpressionAttributeNames={"#blobs": "blobs"},
            ExpressionAttributeValues={":want": {"N": str(want)}, ":hits": {"N": str(hits)}},
            ReturnValues="UPDATED_NEW",
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )

    code, message, resp = _refusal(bump(4, 1))
    assert (code, message) == ("ConditionalCheckFailedException", _REFUSED), (
        f"size(blobs) = 4 over a two-member binary set gave {(code, message)!r}"
    )
    old = resp.get("Item", {})
    assert sorted(old.get("blobs", {}).get("BS", [])) == [b"\x01\x02\x03", b"\x04"], (
        f"the refusal's prior item carried blobs {old.get('blobs')!r}"
    )
    after = _stored(ddb, table, key)
    assert after["hits"] == {"N": "0"}, f"a refused update still wrote hits {after['hits']!r}"

    done = bump(2, 1)()
    assert done.get("Attributes") == {"hits": {"N": "1"}}, (
        f"size(blobs) = 2 update returned {done.get('Attributes')!r}"
    )
    assert _stored(ddb, table, key)["hits"] == {"N": "1"}, "the accepted update left hits unchanged"

    # ADD merges into the set: b"\x04" is already a member, so only one member is new.
    grown = ddb.update_item(
        TableName=table,
        Key=key,
        UpdateExpression="ADD #blobs :more",
        ConditionExpression=_CONDITION,
        ExpressionAttributeNames={"#blobs": "blobs"},
        ExpressionAttributeValues={":want": {"N": "2"}, ":more": {"BS": [b"\x04", b"\x05\x06"]}},
        ReturnValues="UPDATED_NEW",
    )
    assert sorted(grown["Attributes"]["blobs"]["BS"]) == [b"\x01\x02\x03", b"\x04", b"\x05\x06"], (
        f"ADD of one new and one existing member returned {grown['Attributes']!r}"
    )
    members = sorted(_stored(ddb, table, key)["blobs"]["BS"])
    assert members == [b"\x01\x02\x03", b"\x04", b"\x05\x06"], (
        f"stored binary set after ADD is {members!r}"
    )

    code, message, resp = _refusal(bump(2, 2))
    assert (code, message) == ("ConditionalCheckFailedException", _REFUSED), (
        f"the stale count size(blobs) = 2 after ADD gave {(code, message)!r}"
    )
    assert resp.get("Item", {}).get("hits") == {"N": "1"}, (
        f"the stale-count refusal's prior item was {resp.get('Item')!r}"
    )
    assert _stored(ddb, table, key)["hits"] == {"N": "1"}, "a stale-count refusal still wrote hits"

    done = bump(3, 2)()
    assert done.get("Attributes") == {"hits": {"N": "2"}}, (
        f"size(blobs) = 3 after ADD returned {done.get('Attributes')!r}"
    )
    final = _stored(ddb, table, key)
    assert final["hits"] == {"N": "2"} and len(final["blobs"]["BS"]) == 3, (
        f"final item is {final!r}, expected hits 2 and three binary members"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
