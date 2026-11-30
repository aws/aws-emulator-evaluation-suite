"""create-table-sse-unknown-alias-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-sse-unknown-alias-arn-rejected"
GROUP = "sse-key-resolution"
SERVICES = ["dynamodb", "kms"]

_TABLE_WAIT_S = 240


def _refusal(fn, on_accept):
    """(code, message) of the ClientError ``fn`` raises; an acceptance is cleaned up, then fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept()
    raise AssertionError(f"the create was expected to be refused, but it was accepted: {answer!r}")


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


def _create(ddb, name: str, key_ref: str) -> dict:
    return ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key_ref},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable naming an alias ARN no alias holds is refused and leaves no table, while the
    same create naming the ARN of an alias that exists succeeds under that alias's key.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_SSESpecification.html
    """
    ddb = ctx.client("dynamodb")
    kms = ctx.client("kms")
    stem = ctx.unique_name("sim2real-xsvc-noalias-")

    key = kms.create_key(
        Description="sim2real key behind the existing alias",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
    )
    real_alias = f"alias/{stem}-held"
    kms.create_alias(AliasName=real_alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(lambda: kms.delete_alias(AliasName=real_alias))

    arn_prefix = key["Arn"].rsplit(":", 1)[0]
    missing_alias = f"alias/{stem}-never"
    missing_arn = f"{arn_prefix}:{missing_alias}"

    bad_table = f"{stem}-bad"
    code, message = _refusal(
        lambda: _create(ddb, bad_table, missing_arn),
        on_accept=lambda: ctx.on_cleanup(lambda: _drop_table(ddb, bad_table)),
    )
    # DynamoDB relays KMS's own answer, whose request id differs on every call.
    relayed = re.sub(r"Request ID: [^;]+;", "Request ID: <id>;", message)
    expected = (
        "KMS validation error: com.amazonaws.services.kms.model.NotFoundException: "
        f"Alias {missing_arn} is not found. (Service: AWSKMS; Status Code: 400; "
        "Error Code: NotFoundException; Request ID: <id>; Proxy: null)"
    )
    assert (code, relayed) == ("ValidationException", expected), (
        f"CreateTable naming an alias ARN no alias holds gave {code!r}: {message!r}"
    )

    try:
        ddb.describe_table(TableName=bad_table)
        left = "present"
    except ClientError as exc:
        left = exc.response["Error"]["Code"]
    assert left == "ResourceNotFoundException", (
        f"the refused create must leave no table; DescribeTable answered {left!r}"
    )

    good_table = f"{stem}-good"
    ctx.on_cleanup(lambda: _drop_table(ddb, good_table))
    _create(ddb, good_table, f"{arn_prefix}:{real_alias}")
    deadline = time.monotonic() + _TABLE_WAIT_S
    while True:
        table = ddb.describe_table(TableName=good_table)["Table"]
        if table["TableStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, (
            f"control table stayed {table['TableStatus']!r} for {_TABLE_WAIT_S}s"
        )
        time.sleep(2)
    got = table.get("SSEDescription", {}).get("KMSMasterKeyArn")
    assert got == key["Arn"], (
        f"the control table built from the existing alias ARN reports key {got!r}, "
        f"expected the key that alias names"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
