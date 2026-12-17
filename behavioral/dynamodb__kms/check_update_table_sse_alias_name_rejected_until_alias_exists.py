"""update-table-sse-alias-name-rejected-until-alias-exists."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-table-sse-alias-name-rejected-until-alias-exists"
GROUP = "encryption"
SERVICES = ["dynamodb", "kms"]

_SETTLE_S = 600.0
_REQUEST_ID = re.compile(r"Request ID: [0-9A-Za-z-]+;")
_ALIAS_NAMED = re.compile(r"Alias (\S+) is not found\.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was expected to be refused, but it was accepted: {answer!r}")


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until DynamoDB no longer describes it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _settled(ddb, name: str, want_sse: bool) -> dict:
    """The table once it is ACTIVE and, when ``want_sse``, its SSE status is ENABLED."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        table = ddb.describe_table(TableName=name)["Table"]
        sse_status = table.get("SSEDescription", {}).get("Status")
        if table["TableStatus"] == "ACTIVE" and (not want_sse or sse_status == "ENABLED"):
            return table
        assert time.monotonic() < deadline, (
            f"table stayed {table['TableStatus']!r} with SSE {sse_status!r} for {_SETTLE_S}s"
        )
        time.sleep(2)


def _sse_update(ddb, name: str, key_ref: str) -> dict:
    return ddb.update_table(
        TableName=name,
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key_ref},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateTable naming a KMS alias name no alias holds is refused and leaves the table on its
    owned key; once the alias exists the same call binds the key the alias resolves to, by key ARN.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.tutorial.html
    """
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")
    table = ctx.unique_name("sim2real-xsvc-ssealias-")
    alias = f"alias/{table}"

    key = kms.create_key(
        Description="sim2real customer key reached through an alias name",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException",
    ))

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    before = _settled(ddb, table, want_sse=False)
    assert "SSEDescription" not in before, (
        f"a table created without SSESpecification reported {before.get('SSEDescription')!r}"
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "before"}, "note": {"S": "owned-key"}})

    code, message = _refused(lambda: _sse_update(ddb, table, alias))
    named = _ALIAS_NAMED.search(message)
    assert named, f"UpdateTable naming an unheld alias name answered {code!r}: {message!r}"
    alias_arn = key["Arn"].rsplit(":", 1)[0] + ":" + alias
    assert named.group(1) == alias_arn, (
        "the refusal names an alias other than the requested name, qualified by the key's "
        "Region and account"
    )
    template = _REQUEST_ID.sub("Request ID: *;", message.replace(alias_arn, "<alias-arn>"))
    assert (code, template) == (
        "ValidationException",
        "KMS validation error: com.amazonaws.services.kms.model.NotFoundException: "
        "Alias <alias-arn> is not found. (Service: AWSKMS; Status Code: 400; "
        "Error Code: NotFoundException; Request ID: *; Proxy: null)",
    ), f"UpdateTable naming an unheld alias name answered {code!r}: {template!r}"

    unchanged = _settled(ddb, table, want_sse=False)
    assert "SSEDescription" not in unchanged, (
        f"the refused update still changed encryption: {unchanged.get('SSEDescription')!r}"
    )

    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    # A new alias can take a moment to resolve for another service; retry only that refusal.
    for attempt in range(8):
        try:
            _sse_update(ddb, table, alias)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))

    after = _settled(ddb, table, want_sse=True)
    sse = after["SSEDescription"]
    resolved = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
    assert resolved == key["Arn"], "KMS resolved the alias to a key other than the one it targets"
    assert (sse.get("SSEType"), sse.get("KMSMasterKeyArn")) == ("KMS", resolved), (
        f"after the update the table reports SSE {sse!r}; expected type KMS bound to the key "
        f"the alias resolves to (by key ARN, not the alias)"
    )

    got = ddb.get_item(TableName=table, Key={"pk": {"S": "before"}}, ConsistentRead=True)
    assert got.get("Item", {}).get("note") == {"S": "owned-key"}, (
        f"the item written before the key change reads back as {got.get('Item')!r}"
    )
    ddb.put_item(TableName=table, Item={"pk": {"S": "after"}, "note": {"S": "customer-key"}})
    got = ddb.get_item(TableName=table, Key={"pk": {"S": "after"}}, ConsistentRead=True)
    assert got.get("Item", {}).get("note") == {"S": "customer-key"}, (
        f"an item written under the customer key reads back as {got.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
