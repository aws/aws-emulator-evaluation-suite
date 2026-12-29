"""create-table-with-a-key-lacking-maintenance-access-rejected."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-with-a-key-lacking-maintenance-access-rejected"
GROUP = "encryption"
SERVICES = ["kms", "s3", "s3tables"]

_NAMESPACE = "ledger"
_TABLE = "invoices"
_PAYLOAD = b"invoice_id=17,total=42.50\n"
_NO_MAINTENANCE = (
    "Insufficient access to perform table maintenance. Ensure that the key used to encrypt the table"
    " still exists, is active, and has a resource policy granting access to the S3 service principal"
    " 'maintenance.s3tables.amazonaws.com'."
)


def _key_policy(account: str, bucket_arn: str | None) -> str:
    """The account-root statement, plus the S3 Tables maintenance grant when a bucket is named."""
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if bucket_arn:
        statements.append({
            "Sid": "TableMaintenanceUsesKey",
            "Effect": "Allow",
            "Principal": {"Service": "maintenance.s3tables.amazonaws.com"},
            "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
            "Resource": "*",
            "Condition": {"StringLike": {"kms:EncryptionContext:aws:s3:arn": f"{bucket_arn}/*"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_gone(read, not_found: str, what: str, budget_s: float = 90.0) -> None:
    """Poll ``read`` until it raises ``not_found``; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s}s after its delete")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key is accepted only once a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _delete_table(s3t, bucket_arn: str) -> None:
    s3t.delete_table(tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE)
    _until_gone(lambda: s3t.get_table(tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE),
                "NotFoundException", "the table")


def _delete_bucket(s3t, bucket_arn: str) -> None:
    s3t.delete_table_bucket(tableBucketARN=bucket_arn)
    _until_gone(lambda: s3t.get_table_bucket(tableBucketARN=bucket_arn), "NotFoundException",
                "the table bucket")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateTable with a customer key whose policy denies the S3 Tables maintenance principal is
    refused and no table exists; once the policy grants it, the same request creates the table,
    which reports that key and stores objects written to its warehouse under it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-kms-permissions.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-kms-specify.html
    """
    kms = ctx.client("kms")
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-s3t-table-key-"),
        Policy=_key_policy(ctx.account, None),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    # Registered first so it runs last, after the table and its bucket are gone.
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    key_arn = key["Arn"]
    uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(uuid, key["KeyId"]), "CreateKey returned a key id that is not a UUID"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), "CreateKey returned a key ARN not shaped arn:<partition>:kms:<region>:<account>:key/<id>"

    bucket_name = ctx.unique_name("sim2real-s3t-keyed-").lower()
    bucket_arn = s3t.create_table_bucket(name=bucket_name, tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(_teardown(lambda b=bucket_arn: _delete_bucket(s3t, b), "NotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:s3tables:{re.escape(ctx.region)}:{ctx.account}:bucket/{re.escape(bucket_name)}",
        bucket_arn,
    ), "CreateTableBucket returned an ARN not shaped for this Region, account and bucket name"
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[_NAMESPACE])
    ctx.on_cleanup(_teardown(
        lambda b=bucket_arn: s3t.delete_namespace(tableBucketARN=b, namespace=_NAMESPACE),
        "NotFoundException",
    ))
    # Registered before the first create so an unexpected success is still removed.
    ctx.on_cleanup(_teardown(lambda b=bucket_arn: _delete_table(s3t, b), "NotFoundException"))

    def create():
        return s3t.create_table(
            tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE, format="ICEBERG",
            encryptionConfiguration={"sseAlgorithm": "aws:kms", "kmsKeyArn": key_arn},
        )

    code, message = _refusal(create)
    assert (code, message) == ("BadRequestException", _NO_MAINTENANCE), (
        f"CreateTable with a key the maintenance principal cannot use gave {code!r}: {message!r}"
    )
    code, message = _refusal(
        lambda: s3t.get_table(tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE)
    )
    assert (code, message) == ("NotFoundException", "The specified table does not exist."), (
        f"after the refused create, GetTable gave {code!r}: {message!r} instead of not-found"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, bucket_arn))
    created = None
    for attempt in range(8):  # a key policy change reaches S3 Tables after a short delay
        try:
            created = create()
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"], error.get("Message")) != ("BadRequestException", _NO_MAINTENANCE):
                raise
            if attempt == 7:
                raise
            left = ctx.time_left()
            if left is not None and left < 60:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert created is not None, "CreateTable never succeeded after the maintenance grant"

    encryption = s3t.get_table_encryption(
        tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE
    )["encryptionConfiguration"]
    assert encryption == {"sseAlgorithm": "aws:kms", "kmsKeyArn": key_arn}, (
        f"GetTableEncryption reported {encryption!r}, not the table's own key"
    )
    bucket_default = s3t.get_table_bucket_encryption(tableBucketARN=bucket_arn)[
        "encryptionConfiguration"
    ]
    assert bucket_default.get("sseAlgorithm") == "AES256" and "kmsKeyArn" not in bucket_default, (
        f"the bucket default changed to {bucket_default!r} when a table chose its own key"
    )

    table = s3t.get_table(tableBucketARN=bucket_arn, namespace=_NAMESPACE, name=_TABLE)
    warehouse = urlparse(table["warehouseLocation"])
    assert warehouse.scheme == "s3" and warehouse.netloc, (
        f"warehouseLocation {table['warehouseLocation']!r} is not an s3:// bucket address"
    )
    object_key = "data/invoices-0001.txt"
    # Objects in the warehouse are removed with their table.
    s3.put_object(Bucket=warehouse.netloc, Key=object_key, Body=_PAYLOAD)
    head = s3.head_object(Bucket=warehouse.netloc, Key=object_key)
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"an object written to the table is stored under {head.get('ServerSideEncryption')!r} "
        f"with key {head.get('SSEKMSKeyId')!r}, not the table's key"
    )
    body = s3.get_object(Bucket=warehouse.netloc, Key=object_key)["Body"].read()
    assert body == _PAYLOAD, f"the object read back as {body!r}, not the bytes written"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
