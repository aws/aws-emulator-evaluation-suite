"""create-table-sse-unknown-alias-name-rejected."""

from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-sse-unknown-alias-name-rejected"
GROUP = "sse-customer-key"
SERVICES = ["dynamodb", "kms"]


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


def _drop_table(ddb, name: str) -> None:
    # The table keeps using its key while it deletes, so the key's teardown waits on this.
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _create(ctx, ddb, name: str, key_ref: str):
    def call():
        out = ddb.create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key_ref},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), "ResourceNotFoundException"))
        return out

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable naming its SSE key by an alias name no alias holds is refused with KMS's
    not-found relayed and creates no table; the same create naming a held alias succeeds.
    """
    kms = ctx.client("kms")
    ddb = ctx.client("dynamodb")
    stem = ctx.unique_name("sim2real-xsvc-ddbnoal-")

    key = kms.create_key(
        Description="customer key behind the held alias",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    held = f"alias/{stem}-held"
    kms.create_alias(AliasName=held, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=held), "NotFoundException"))

    missing = f"alias/{stem}-absent"
    refused_table = f"{stem}-no"
    code, message = _refused(_create(ctx, ddb, refused_table, missing))
    # The relayed KMS answer carries a request id that differs on every call.
    relayed = re.sub(r"Request ID: [^;]+;", "Request ID: <id>;", message)
    missing_arn = f"arn:{key['Arn'].split(':')[1]}:kms:{ctx.region}:{ctx.account}:{missing}"
    expected = (
        "KMS validation error: com.amazonaws.services.kms.model.NotFoundException: "
        f"Alias {missing_arn} is not found. (Service: AWSKMS; Status Code: 400; "
        "Error Code: NotFoundException; Request ID: <id>; Proxy: null)"
    )
    assert (code, relayed) == ("ValidationException", expected), (
        f"CreateTable naming an alias name no alias holds answered {code!r}: {relayed!r}"
    )

    try:
        ddb.describe_table(TableName=refused_table)
        left = "a table"
    except ClientError as exc:
        left = exc.response["Error"]["Code"]
    assert left == "ResourceNotFoundException", (
        f"the refused create left {left!r} behind; DescribeTable should not find it"
    )

    accepted_table = f"{stem}-ok"
    made = _create(ctx, ddb, accepted_table, held)()["TableDescription"]
    assert made["TableName"] == accepted_table, f"the create naming the held alias answered {made!r}"
    ddb.get_waiter("table_exists").wait(
        TableName=accepted_table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    sse = ddb.describe_table(TableName=accepted_table)["Table"].get("SSEDescription", {})
    assert (sse.get("SSEType"), sse.get("KMSMasterKeyArn") == key["Arn"]) == ("KMS", True), (
        f"the table created under the held alias describes SSE {sse!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
