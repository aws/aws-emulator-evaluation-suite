"""create-table-sse-alias-arn-binds-the-key-not-the-alias."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-sse-alias-arn-binds-the-key-not-the-alias"
GROUP = "sse-key-resolution"
SERVICES = ["dynamodb", "kms"]

_TABLE_WAIT_S = 240


def _guarded(undo, *gone_codes: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone, so its key outlives every use of it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _until_active(ddb, name: str) -> dict:
    deadline = time.monotonic() + _TABLE_WAIT_S
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        if table["TableStatus"] == "ACTIVE":
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f"table stayed {table['TableStatus']!r} for {_TABLE_WAIT_S}s instead of ACTIVE"
            )
        time.sleep(2)


def _new_key(ctx, kms, purpose: str) -> dict:
    meta = kms.create_key(
        Description=f"sim2real {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
    )
    return meta


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTable given a KMS alias ARN reports the ARN of the key the alias names, keeps that key
    after the alias moves to another key, and serves reads and writes under it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_SSESpecification.html
    """
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")
    table = ctx.unique_name("sim2real-xsvc-aliasarn-")

    first = _new_key(ctx, kms, "table key the alias names at create")
    second = _new_key(ctx, kms, "key the alias moves to afterwards")

    alias_name = f"alias/{table}"
    kms.create_alias(AliasName=alias_name, TargetKeyId=first["KeyId"])
    ctx.on_cleanup(_guarded(lambda: kms.delete_alias(AliasName=alias_name), "NotFoundException"))
    # An alias ARN shares the key ARN's partition, Region and account; only the resource differs.
    alias_arn = f"{first['Arn'].rsplit(':', 1)[0]}:{alias_name}"
    # The alias listing converges after CreateAlias; poll it rather than read it once.
    deadline = time.monotonic() + 60
    while True:
        listed = {a["AliasName"]: a for a in kms.list_aliases(KeyId=first["KeyId"])["Aliases"]}
        if alias_name in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed.get(alias_name, {}).get("AliasArn") == alias_arn, (
        f"KMS lists the alias on the first key as {listed.get(alias_name)!r}, "
        f"expected AliasArn {alias_arn!r}"
    )

    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    created = ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": alias_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]
    at_create = created.get("SSEDescription", {})
    assert at_create.get("KMSMasterKeyArn") == first["Arn"], (
        f"CreateTable answered key ARN {at_create.get('KMSMasterKeyArn')!r} for the alias "
        f"ARN, expected the ARN of the key it names {first['Arn']!r}"
    )

    active = _until_active(ddb, table)
    sse = active.get("SSEDescription", {})
    assert (sse.get("Status"), sse.get("SSEType"), sse.get("KMSMasterKeyArn")) == (
        "ENABLED", "KMS", first["Arn"]
    ), f"the active table reports SSE {sse!r}, expected ENABLED KMS under the first key"

    kms.update_alias(AliasName=alias_name, TargetKeyId=second["KeyId"])
    # UpdateAlias converges over time; the table is read only once the alias names the second key.
    deadline = time.monotonic() + 90
    while True:
        moved = kms.describe_key(KeyId=alias_arn)["KeyMetadata"]["Arn"]
        if moved == second["Arn"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert moved == second["Arn"], (
        f"after UpdateAlias the alias ARN resolves to {moved!r}, expected the second key"
    )

    item = {"pk": {"S": "order-7"}, "total": {"N": "42"}}
    ddb.put_item(TableName=table, Item=item)
    got = ddb.get_item(TableName=table, Key={"pk": {"S": "order-7"}}, ConsistentRead=True)
    assert got.get("Item") == item, (
        f"a consistent read of the written item returned {got.get('Item')!r}, expected {item!r}"
    )

    after = ddb.describe_table(TableName=table)["Table"].get("SSEDescription", {})
    assert after.get("KMSMasterKeyArn") == first["Arn"], (
        f"after the alias moved, the table reports key ARN {after.get('KMSMasterKeyArn')!r}; "
        f"it binds the key resolved at create, {first['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
