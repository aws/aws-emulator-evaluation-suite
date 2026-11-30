"""scan-filter-map-key-over-65535-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-filter-map-key-over-65535-characters-rejected"
GROUP = "legacy-filters"
SERVICES = ["dynamodb"]

_KEY_MAX = 65535
_TOO_LARGE = "Attribute name is too large, must be less than 65536 bytes"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it answered {result!r}")


def _teardown_table(ddb, name: str):
    def undo() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
        )

    return undo


def _scan_eq(ddb, table: str, doc: dict) -> list[str]:
    """Partition keys of every item whose ``doc`` map equals ``doc``, over every page."""
    keys: list[str] = []
    kwargs = {
        "TableName": table,
        "ConsistentRead": True,
        "ScanFilter": {"doc": {"AttributeValueList": [{"M": doc}], "ComparisonOperator": "EQ"}},
    }
    while True:
        page = ddb.scan(**kwargs)
        keys.extend(item["pk"]["S"] for item in page["Items"])
        if "LastEvaluatedKey" not in page:
            return sorted(keys)
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A legacy ScanFilter EQ on a map with a 65535-character key matches only the item holding that
    exact map; a 65536-character or an empty map key is refused in the filter and in the item.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-behav-ddb-mapkey-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    long_key = "k" * (_KEY_MAX - 1) + "a"
    near_key = "k" * (_KEY_MAX - 1) + "b"
    assert len(long_key) == _KEY_MAX, f"built a key of {len(long_key)} characters"
    ddb.put_item(TableName=table, Item={"pk": {"S": "at-limit"}, "doc": {"M": {long_key: {"S": "v"}}}})
    ddb.put_item(TableName=table, Item={"pk": {"S": "neighbour"}, "doc": {"M": {near_key: {"S": "v"}}}})

    matched = _scan_eq(ddb, table, {long_key: {"S": "v"}})
    assert matched == ["at-limit"], f"EQ on the 65535-character map key matched {matched!r}"

    got = _refusal(lambda: _scan_eq(ddb, table, {"": {"S": "v"}}))
    assert got == ("ValidationException", "Empty attribute name"), f"an empty map key gave {got!r}"

    over_key = long_key + "k"
    got = _refusal(lambda: _scan_eq(ddb, table, {over_key: {"S": "v"}}))
    assert got == ("ValidationException", _TOO_LARGE), f"a 65536-character map key gave {got!r}"

    got = _refusal(
        lambda: ddb.put_item(
            TableName=table, Item={"pk": {"S": "over"}, "doc": {"M": {over_key: {"S": "v"}}}}
        )
    )
    assert got == ("ValidationException", f"1 validation error detected: {_TOO_LARGE}"), (
        f"storing a 65536-character map key gave {got!r}"
    )

    got = _refusal(
        lambda: ddb.put_item(
            TableName=table, Item={"pk": {"S": "blank"}, "doc": {"M": {"": {"S": "v"}}}}
        )
    )
    assert got == ("ValidationException", "1 validation error detected: Empty attribute name"), (
        f"storing an empty map key gave {got!r}"
    )

    for refused in ("over", "blank"):
        stored = ddb.get_item(TableName=table, Key={"pk": {"S": refused}}, ConsistentRead=True)
        assert "Item" not in stored, f"the refused item {refused!r} was stored"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
