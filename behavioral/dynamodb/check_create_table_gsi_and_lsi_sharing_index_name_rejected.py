"""create-table-gsi-and-lsi-sharing-index-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-gsi-and-lsi-sharing-index-name-rejected"
GROUP = "negative-classes"
SERVICES = ["dynamodb"]

_SHARED_NAME_COLLISION = (
    "ValidationException",
    "One or more parameter values were invalid: Duplicate index name: shared-idx",
)


def expect_error(fn, code, message):
    """Call fn(); assert the ClientError it raises is exactly (code, message)."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        assert err.get("Code") == code, f"expected code {code!r}, got {err.get('Code')!r}"
        assert err.get("Message") == message, (
            f"expected message {message!r}, got {err.get('Message')!r}"
        )
        return
    raise AssertionError(f"expected {code}: {message!r}, but the call succeeded: {result!r}")


def _delete_if_present(ddb, table_name):
    """Delete table_name if a wrongly-accepted call created it; tolerate it already being gone."""
    try:
        ddb.delete_table(TableName=table_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable refuses a GSI and an LSI declared under the same IndexName; the identical
    request with the LSI renamed is created and describes back each index's own key schema
    and projection, not merely its name.
    """
    ddb = ctx.client("dynamodb")
    key_schema = [
        {"AttributeName": "pk", "KeyType": "HASH"},
        {"AttributeName": "sk", "KeyType": "RANGE"},
    ]
    attribute_definitions = [
        {"AttributeName": "pk", "AttributeType": "S"},
        {"AttributeName": "sk", "AttributeType": "S"},
        {"AttributeName": "gsiPk", "AttributeType": "S"},
        {"AttributeName": "lsiSk", "AttributeType": "S"},
    ]
    gsi_key_schema = [
        {"AttributeName": "gsiPk", "KeyType": "HASH"},
        {"AttributeName": "sk", "KeyType": "RANGE"},
    ]
    lsi_key_schema = [
        {"AttributeName": "pk", "KeyType": "HASH"},
        {"AttributeName": "lsiSk", "KeyType": "RANGE"},
    ]
    shared_name = "shared-idx"

    colliding_table = ctx.unique_name("sim2real-behav-ddb-idxcollide-")
    ctx.on_cleanup(lambda: _delete_if_present(ddb, colliding_table))
    expect_error(
        lambda: ddb.create_table(
            TableName=colliding_table,
            KeySchema=key_schema,
            AttributeDefinitions=attribute_definitions,
            BillingMode="PAY_PER_REQUEST",
            GlobalSecondaryIndexes=[
                {
                    "IndexName": shared_name,
                    "KeySchema": gsi_key_schema,
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            LocalSecondaryIndexes=[
                {
                    "IndexName": shared_name,
                    "KeySchema": lsi_key_schema,
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ),
        *_SHARED_NAME_COLLISION,
    )
    got = _describe_missing(ddb, colliding_table)
    expected_missing = (
        "ResourceNotFoundException", f"Requested resource not found: Table: {colliding_table} not found"
    )
    assert got == expected_missing, (
        f"the rejected CreateTable must not create a table: expected {expected_missing!r}, got {got!r}"
    )

    # Positive control: the identical request, with the LSI alone renamed, is accepted; each
    # index describes back its own key schema and projection, not merely its name.
    distinct_name = "renamed-lsi"
    table = ctx.unique_name("sim2real-behav-ddb-idxdistinct-")
    ddb.create_table(
        TableName=table,
        KeySchema=key_schema,
        AttributeDefinitions=attribute_definitions,
        BillingMode="PAY_PER_REQUEST",
        GlobalSecondaryIndexes=[
            {
                "IndexName": shared_name,
                "KeySchema": gsi_key_schema,
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        LocalSecondaryIndexes=[
            {
                "IndexName": distinct_name,
                "KeySchema": lsi_key_schema,
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_if_present(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 250}
    )
    desc = ddb.describe_table(TableName=table)["Table"]

    gsis = {g["IndexName"]: g for g in desc.get("GlobalSecondaryIndexes", [])}
    lsis = {i["IndexName"]: i for i in desc.get("LocalSecondaryIndexes", [])}
    assert set(gsis) == {shared_name}, f"expected GSIs { {shared_name}!r}, got {set(gsis)!r}"
    assert gsis[shared_name]["KeySchema"] == gsi_key_schema, (
        f"GSI {shared_name!r} key schema {gsis[shared_name]['KeySchema']!r}, "
        f"expected {gsi_key_schema!r}"
    )
    assert gsis[shared_name]["Projection"] == {"ProjectionType": "ALL"}, (
        f"GSI {shared_name!r} projection {gsis[shared_name]['Projection']!r}, expected ALL"
    )
    assert set(lsis) == {distinct_name}, f"expected LSIs { {distinct_name}!r}, got {set(lsis)!r}"
    assert lsis[distinct_name]["KeySchema"] == lsi_key_schema, (
        f"LSI {distinct_name!r} key schema {lsis[distinct_name]['KeySchema']!r}, "
        f"expected {lsi_key_schema!r}"
    )
    assert lsis[distinct_name]["Projection"] == {"ProjectionType": "KEYS_ONLY"}, (
        f"LSI {distinct_name!r} projection {lsis[distinct_name]['Projection']!r}, "
        f"expected KEYS_ONLY"
    )


def _describe_missing(ddb, table_name):
    """Return (Code, Message) of the ClientError DescribeTable raises for an absent table."""
    try:
        result = ddb.describe_table(TableName=table_name)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected DescribeTable to fail, but it returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
