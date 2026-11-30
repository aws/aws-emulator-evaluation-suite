"""binary-sort-key-begins-with-selects-by-byte-prefix."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "binary-sort-key-begins-with-selects-by-byte-prefix"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]

#: Every sort key in the BLOB partition, in unsigned-byte ascending order.
_KEYS = (b"\x01", b"\x01\x02", b"\x01\x02\x00", b"\x01\x02\xff", b"\x01\x03", b"\x7f\x02",
         b"\x81\x02", b"\xff", b"\xff\x00")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """begins_with on a Binary sort key matches by raw byte prefix, in unsigned byte order, within one partition.

    A match on the base64 text instead of the bytes misses every longer key under a padded prefix.
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Query.KeyConditionExpressions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-binpfx-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "B"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    for sk in reversed(_KEYS):
        ddb.put_item(TableName=name, Item={"PK": {"S": "BLOB"}, "SK": {"B": sk}, "v": {"S": sk.hex()}})
    ddb.put_item(TableName=name, Item={"PK": {"S": "OTHER"}, "SK": {"B": b"\x01\x02"},
                                       "v": {"S": "other"}})

    def q(prefix: bytes, **kw) -> list[bytes]:
        resp = ddb.query(TableName=name, ConsistentRead=True,
                         KeyConditionExpression="PK = :p AND begins_with(SK, :s)",
                         ExpressionAttributeValues={":p": {"S": "BLOB"}, ":s": {"B": prefix}}, **kw)
        assert resp["Count"] == len(resp["Items"]), (
            f"Count {resp['Count']} disagrees with {len(resp['Items'])} returned items")
        return [i["SK"]["B"] for i in resp["Items"]]

    def hexes(keys) -> list[str]:
        return [k.hex() for k in keys]

    want = [k for k in _KEYS if k.startswith(b"\x01\x02")]
    got = q(b"\x01\x02")
    assert got == want, (
        f"begins_with(SK, 0x0102) returned {hexes(got)!r}, expected {hexes(want)!r}: every key "
        f"whose bytes start 01 02, ascending by unsigned byte, and none from the OTHER partition")
    back = q(b"\x01\x02", ScanIndexForward=False)
    assert back == list(reversed(want)), (
        f"ScanIndexForward=False returned {hexes(back)!r}, expected {hexes(reversed(want))!r}")
    high = q(b"\xff")
    assert high == [b"\xff", b"\xff\x00"], (
        f"begins_with(SK, 0xff) returned {hexes(high)!r}, expected ['ff', 'ff00']: a high byte "
        f"is matched as unsigned and 0x81 02 does not start with it")
    longer = q(b"\x01\x02\x00\x00")
    assert longer == [], (
        f"begins_with on a prefix longer than every stored key returned {hexes(longer)!r}, "
        f"expected no items")
    item = ddb.get_item(TableName=name, Key={"PK": {"S": "BLOB"}, "SK": {"B": b"\x01\x02\xff"}},
                        ConsistentRead=True)["Item"]
    assert item["v"] == {"S": "0102ff"}, f"GetItem on SK 0x0102ff read back {item['v']!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
