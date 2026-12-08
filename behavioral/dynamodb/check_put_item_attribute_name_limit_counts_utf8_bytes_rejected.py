"""put-item-attribute-name-limit-counts-utf8-bytes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-attribute-name-limit-counts-utf8-bytes-rejected"
GROUP = "limits"
SERVICES = ["dynamodb"]

_LIMIT_BYTES = 65535
_OVER_MESSAGE = (
    "1 validation error detected: Attribute name is too large, must be less than 65536 bytes"
)

# Each pair holds names with an equal character count; only the byte count differs.
_NAMES = {
    "two-byte-fits": "é" * 32767 + "z",
    "two-byte-over": "é" * 32768,
    "four-byte-fits": "\U0001f9ca" * 16383 + "€",
    "four-byte-over": "\U0001f9ca" * 16384,
}


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that is accepted fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the write was expected to be refused but was accepted: {answer!r}")


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _stored(ddb, table: str, pk: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An item attribute name is limited to 65535 UTF-8 bytes, not characters: a two- or four-byte
    name of 65535 bytes is stored and read back intact, and one with the same character count but
    65536 bytes is refused and writes nothing.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-namebytes-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    for width in ("two-byte", "four-byte"):
        fits, over = _NAMES[f"{width}-fits"], _NAMES[f"{width}-over"]
        assert len(fits) == len(over), f"{width}: names differ in characters {len(fits)} vs {len(over)}"
        sizes = (len(fits.encode()), len(over.encode()))
        assert sizes == (_LIMIT_BYTES, _LIMIT_BYTES + 1), f"{width}: name byte sizes {sizes!r}"

        ddb.put_item(TableName=table, Item={"pk": {"S": f"{width}-fits"}, fits: {"N": "1"}})
        item = _stored(ddb, table, f"{width}-fits")
        assert item is not None, f"{width}: the item with a {_LIMIT_BYTES}-byte name was not stored"
        names = sorted(k for k in item if k != "pk")
        assert [len(n.encode()) for n in names] == [_LIMIT_BYTES], (
            f"{width}: stored attribute name byte lengths {[len(n.encode()) for n in names]!r}, "
            f"expected [{_LIMIT_BYTES}]"
        )
        assert names[0] == fits and item[fits] == {"N": "1"}, (
            f"{width}: the name did not read back intact ({len(names[0])} characters) "
            f"or its value changed to {item.get(fits)!r}"
        )

        got = _refused(lambda over=over, width=width: ddb.put_item(
            TableName=table, Item={"pk": {"S": f"{width}-over"}, over: {"N": "1"}}
        ))
        assert got == ("ValidationException", _OVER_MESSAGE), (
            f"{width}: a {len(over)}-character, {_LIMIT_BYTES + 1}-byte name gave {got!r}"
        )
        leaked = _stored(ddb, table, f"{width}-over")
        assert leaked is None, f"{width}: the refused item was stored anyway with keys {sorted(len(k) for k in leaked)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
