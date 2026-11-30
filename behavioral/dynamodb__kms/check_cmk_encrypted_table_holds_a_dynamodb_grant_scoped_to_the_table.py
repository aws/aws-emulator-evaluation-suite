"""cmk-encrypted-table-holds-a-dynamodb-grant-scoped-to-the-table."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-encrypted-table-holds-a-dynamodb-grant-scoped-to-the-table"
GROUP = "encryption"
SERVICES = ["dynamodb", "kms"]

_ACTIVE_BUDGET_S = 180.0
_GRANT_WINDOW_S = 15.0


def _table_status(ddb, table: str) -> str | None:
    try:
        return ddb.describe_table(TableName=table)["Table"]["TableStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_table_until_gone(ddb, table: str, gone: dict, budget_s: float = 300.0) -> None:
    # DeleteTable refuses a table that is still CREATING, so wait for it to settle first.
    deadline = time.monotonic() + budget_s
    status = _table_status(ddb, table)
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(3)
        status = _table_status(ddb, table)
    if status is not None:
        ddb.delete_table(TableName=table)
        # DynamoDB deletes the table in the background, still using its key until it is gone.
        while status is not None:
            if time.monotonic() > deadline:
                raise AssertionError(f"table {table} still {status!r} after {budget_s}s")
            time.sleep(3)
            status = _table_status(ddb, table)
    gone["table"] = True


def _retire_key(kms, key_id: str, gone: dict) -> None:
    if not gone.get("table"):
        raise AssertionError(
            f"LEAK: KMS key {key_id} left enabled; the table using it is not confirmed gone"
        )
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table encrypted with a customer managed key makes DynamoDB create a grant on that key,
    constrained to the table by the aws:dynamodb:tableName encryption context.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/example_kms_ListGrants_section.html
    """
    kms = ctx.client("kms")
    ddb = ctx.client("dynamodb")
    key = kms.create_key(Description=ctx.unique_name("sim2real-behav-ddbgrant-"))["KeyMetadata"]
    gone: dict = {}
    ctx.on_cleanup(lambda: _retire_key(kms, key["KeyId"], gone))
    table = ctx.unique_name("sim2real-behav-ddbgrant-")
    # Registered first: it finds no table if CreateTable fails, and so still releases the key.
    ctx.on_cleanup(lambda: _delete_table_until_gone(ddb, table, gone))
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key["Arn"]},
    )

    status = "CREATING"
    deadline = time.monotonic() + _ACTIVE_BUDGET_S
    while time.monotonic() < deadline:
        status = ddb.describe_table(TableName=table)["Table"]["TableStatus"]
        if status == "ACTIVE":
            break
        time.sleep(3)
    assert status == "ACTIVE", f"the table ended {status!r}"

    # The grant exists by the time the table serves requests; a short window absorbs listing lag.
    scoped = []
    deadline = time.monotonic() + _GRANT_WINDOW_S
    while True:
        grants = kms.list_grants(KeyId=key["KeyId"])["Grants"]
        scoped = [
            g for g in grants
            if g.get("Constraints", {}).get("EncryptionContextSubset", {})
            .get("aws:dynamodb:tableName") == table
        ]
        if scoped or time.monotonic() >= deadline:
            break
        time.sleep(3)
    assert scoped, (
        f"the ACTIVE table {table!r} encrypted with {key['Arn']} left no grant constrained to it "
        f"on the key; ListGrants returned {kms.list_grants(KeyId=key['KeyId'])['Grants']!r}"
    )
    assert "Decrypt" in scoped[0]["Operations"] and "GenerateDataKey" in scoped[0]["Operations"], (
        f"the DynamoDB grant permits {scoped[0]['Operations']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
