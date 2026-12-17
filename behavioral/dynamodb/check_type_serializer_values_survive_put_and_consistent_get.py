"""type-serializer-values-survive-put-and-consistent-get."""
from __future__ import annotations

from decimal import Decimal

from boto3.dynamodb.types import Binary, TypeDeserializer, TypeSerializer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "type-serializer-values-survive-put-and-consistent-get"
GROUP = "sdk-types"
SERVICES = ["dynamodb"]

# 38 significant digits: the most a DynamoDB number holds without rounding.
_WIDE = Decimal("12345678901234567890.123456789012345678")
_LARGEST = Decimal("9.9999999999999999999999999999999999999E+125")
_SMALLEST = Decimal("1E-130")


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


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _sample() -> dict:
    return {
        "pk": "typed-record",
        "wide": _WIDE,
        "largest": _LARGEST,
        "smallest": _SMALLEST,
        "negative": Decimal("-0.25"),
        "padded": Decimal("0012.5000"),
        "flag": False,
        "nothing": None,
        "blank": "",
        "raw": Binary(b"\x00\xfe\x7f"),
        "words": {"amber", "teal", "été"},
        "amounts": {Decimal("3"), Decimal("-7.125"), Decimal("1E+20")},
        "blobs": {Binary(b"\x01"), Binary(b"\x02\x03")},
        "tree": {
            "outer": {
                "inner": [Decimal("1"), "two", {"three": [True, None, b"\x09"]}],
                "hollow_map": {},
                "hollow_list": [],
            }
        },
    }


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """An item built by boto3's TypeSerializer (38-digit and edge-of-range numbers, every set type,
    nested maps and lists, NULL, empty string) reads back unchanged, numbers with zeroes trimmed;
    the largest number is graded by its stored value, not decoded by the deserializer.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.NamingRulesDataTypes.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-typeser-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    original = _sample()
    ser = TypeSerializer()
    wire_item = {name: ser.serialize(value) for name, value in original.items()}
    ddb.put_item(TableName=table, Item=wire_item)

    got = ddb.get_item(TableName=table, Key={"pk": {"S": "typed-record"}}, ConsistentRead=True)
    assert "Item" in got, f"the item just written was not returned by a consistent read: {got!r}"
    stored = got["Item"]
    assert set(stored) == set(original), (
        f"stored attribute names {sorted(stored)!r} differ from written {sorted(original)!r}"
    )

    # The service keeps every one of the 38 digits and the range edges as written.
    assert stored["wide"] == {"N": "12345678901234567890.123456789012345678"}, (
        f"a 38-digit number came back as {stored['wide']!r}"
    )
    # The text form of a range edge is not fixed (plain or exponent); its value is.
    assert Decimal(stored["largest"]["N"]) == _LARGEST, (
        f"the largest positive number came back as {stored['largest']!r}"
    )
    assert Decimal(stored["smallest"]["N"]) == _SMALLEST, (
        f"the smallest positive number came back as {stored['smallest']!r}"
    )
    # Leading and trailing zeroes are trimmed from a stored number.
    assert stored["padded"] == {"N": "12.5"}, (
        f"a number sent as '12.5000' came back as {stored['padded']!r}, expected '12.5'"
    )
    assert stored["nothing"] == {"NULL": True}, f"a NULL attribute came back as {stored['nothing']!r}"
    assert stored["blank"] == {"S": ""}, f"an empty string came back as {stored['blank']!r}"

    # The largest number comes back as up to 126 plain digits, more than the 38-digit
    # decoding context accepts, so it is graded by value above and left out of decoding.
    deser = TypeDeserializer()
    decoded = {name: deser.deserialize(value) for name, value in stored.items() if name != "largest"}
    decoded["largest"] = Decimal(stored["largest"]["N"])
    for name, value in original.items():
        assert decoded[name] == value, (
            f"attribute {name!r} decoded to {decoded[name]!r}, expected {value!r}"
        )
    assert isinstance(decoded["words"], set) and isinstance(decoded["blobs"], set), (
        f"sets decoded as {type(decoded['words']).__name__} and {type(decoded['blobs']).__name__}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
