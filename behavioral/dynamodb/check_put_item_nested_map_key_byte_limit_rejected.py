"""put-item-nested-map-key-byte-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-nested-map-key-byte-limit-rejected"
GROUP = "limits"
SERVICES = ["dynamodb"]

_MAX_BYTES = 65535
_TOO_LARGE = "1 validation error detected: Attribute name is too large, must be less than 65536 bytes"
_EMPTY = "1 validation error detected: Empty attribute name"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be refused but succeeded: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A key inside an M attribute may be up to 65535 bytes: that key is stored and read back,
    while one byte more (ASCII or two-byte UTF-8) or an empty key is refused and nothing is written.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-mapkey-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    widest = "m" * _MAX_BYTES
    ddb.put_item(
        TableName=table,
        Item={"pk": {"S": "fits"}, "doc": {"M": {widest: {"N": "7"}, "short": {"S": "kept"}}}},
    )
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": "fits"}}, ConsistentRead=True)
    doc = stored.get("Item", {}).get("doc", {}).get("M", {})
    assert sorted(len(k) for k in doc) == [5, _MAX_BYTES], (
        f"the stored map should hold a 5- and a {_MAX_BYTES}-byte key; key lengths {sorted(len(k) for k in doc)!r}"
    )
    assert doc.get(widest) == {"N": "7"}, f"the value under the widest key read back as {doc.get(widest)!r}"

    oversized = {
        "ascii": "m" * (_MAX_BYTES + 1),
        # 32768 two-byte characters: fewer characters than the limit, one byte over it.
        "utf8": "é" * ((_MAX_BYTES + 1) // 2),
    }
    for label, key in oversized.items():
        got = _refusal(lambda key=key, label=label: ddb.put_item(
            TableName=table, Item={"pk": {"S": label}, "doc": {"M": {key: {"S": "x"}}}}
        ))
        assert got == ("ValidationException", _TOO_LARGE), (
            f"a {len(key.encode())}-byte {label} map key should be refused as too large; got {got!r}"
        )
        absent = ddb.get_item(TableName=table, Key={"pk": {"S": label}}, ConsistentRead=True)
        assert "Item" not in absent, f"the refused {label} item was stored anyway: {absent.get('Item')!r}"

    got = _refusal(lambda: ddb.put_item(
        TableName=table, Item={"pk": {"S": "blank"}, "doc": {"M": {"": {"S": "x"}}}}
    ))
    assert got == ("ValidationException", _EMPTY), f"an empty map key should be refused; got {got!r}"
    absent = ddb.get_item(TableName=table, Key={"pk": {"S": "blank"}}, ConsistentRead=True)
    assert "Item" not in absent, f"the item with an empty map key was stored anyway: {absent.get('Item')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
