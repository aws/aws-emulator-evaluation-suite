"""put-object-customer-key-with-server-side-encryption-header-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-customer-key-with-server-side-encryption-header-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_CONFLICT = (
    "InvalidArgument",
    "Server Side Encryption with Customer provided key is incompatible with the encryption "
    "method specified",
)


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; raises if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket, and wait until it is gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    s3.get_waiter("bucket_not_exists").wait(
        Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [obj["Key"] for page in pages for obj in page.get("Contents", [])]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObject carrying a customer-provided key and an x-amz-server-side-encryption header is
    refused as incompatible and stores nothing; either encryption alone is accepted and stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerSideEncryptionCustomerKeys.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ssec-put-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    # New general purpose buckets block SSE-C uploads until the bucket allows them.
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    customer_key = hashlib.sha256(f"customer key {bucket}".encode()).digest()
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}
    payload = b"customer-key payload\n"

    s3.put_object(Bucket=bucket, Key="ssec/only.txt", Body=payload, **ssec)
    head = s3.head_object(Bucket=bucket, Key="ssec/only.txt", **ssec)
    assert head.get("SSECustomerAlgorithm") == "AES256", (
        f"an SSE-C object reported SSECustomerAlgorithm {head.get('SSECustomerAlgorithm')!r}"
    )
    assert "ServerSideEncryption" not in head, (
        f"an SSE-C object also reported ServerSideEncryption {head.get('ServerSideEncryption')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="ssec/only.txt", **ssec)["Body"].read()
    assert body == payload, f"the SSE-C object read back as {body!r}, expected {payload!r}"

    s3.put_object(Bucket=bucket, Key="sse/only.txt", Body=payload, ServerSideEncryption="AES256")
    plain = s3.head_object(Bucket=bucket, Key="sse/only.txt")
    assert plain.get("ServerSideEncryption") == "AES256", (
        f"an SSE-S3 object reported ServerSideEncryption {plain.get('ServerSideEncryption')!r}"
    )

    status, code, message = _refusal(
        lambda: s3.put_object(
            Bucket=bucket, Key="both/refused.txt", Body=payload,
            ServerSideEncryption="AES256", **ssec,
        )
    )
    assert (code, message) == _CONFLICT, (
        f"SSE-C with an SSE header was refused with {(code, message)!r}, expected {_CONFLICT!r}"
    )
    assert status == 400, f"the conflicting PutObject answered HTTP {status!r}, expected 400"

    stored = _keys_under(s3, bucket, "both/")
    assert stored == [], f"the refused PutObject left objects behind: {stored!r}"
    _, missing, _ = _refusal(lambda: s3.head_object(Bucket=bucket, Key="both/refused.txt"))
    assert missing == "404", f"HeadObject of the refused key answered {missing!r}, expected '404'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
