"""execute-transaction-parameter-map-key-over-65535-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-parameter-map-key-over-65535-chars-rejected"
GROUP = "partiql-limits"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"ExecuteTransaction was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete the table and wait until it is gone; only ResourceNotFound counts as gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _insert(table, ident, doc):
    """One parameterised INSERT whose 'doc' attribute is the map ``doc``."""
    return {
        "Statement": f"INSERT INTO \"{table}\" VALUE {{'id': ?, 'doc': ?}}",
        "Parameters": [{"S": ident}, {"M": doc}],
    }


def _stored(ddb, table, ident):
    return ddb.get_item(TableName=table, Key={"id": {"S": ident}}, ConsistentRead=True).get("Item")


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A map parameter in ExecuteTransaction takes a 65535-character key but not a 65536-character
    or an empty one; either refusal fails the whole call, so its valid sibling insert is not written.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-txmapkey-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    longest = "k" * 65535
    ddb.execute_transaction(TransactStatements=[
        _insert(table, "at-limit", {longest: {"S": "long"}}),
        _insert(table, "plain", {"note": {"S": "valid"}}),
    ])
    at_limit = _stored(ddb, table, "at-limit")
    assert at_limit is not None and at_limit.get("doc") == {"M": {longest: {"S": "long"}}}, (
        f"the 65535-character map key did not round-trip; stored key lengths "
        f"{sorted(len(k) for k in (at_limit or {}).get('doc', {}).get('M', {}))!r}"
    )
    plain = _stored(ddb, table, "plain")
    assert plain == {"id": {"S": "plain"}, "doc": {"M": {"note": {"S": "valid"}}}}, (
        f"the sibling insert of the accepted transaction reads {plain!r}"
    )

    too_long = "k" * 65536
    got = _refusal(lambda: ddb.execute_transaction(TransactStatements=[
        _insert(table, "sibling-a", {"note": {"S": "valid"}}),
        _insert(table, "over-limit", {too_long: {"S": "long"}}),
    ]))
    assert got == (
        "ValidationException",
        "Attribute name is too large, must be less than 65536 bytes",
    ), f"a 65536-character map key answered {got!r}"

    got = _refusal(lambda: ddb.execute_transaction(TransactStatements=[
        _insert(table, "sibling-b", {"note": {"S": "valid"}}),
        _insert(table, "empty-key", {"": {"S": "blank"}}),
    ]))
    assert got == ("ValidationException", "Empty attribute name"), (
        f"an empty map key answered {got!r}"
    )

    for ident in ("sibling-a", "over-limit", "sibling-b", "empty-key"):
        item = _stored(ddb, table, ident)
        assert item is None, f"a refused transaction still wrote {ident!r}: attributes {sorted(item or {})!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
