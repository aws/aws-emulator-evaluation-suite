"""copy-object-customer-key-destination-with-server-side-encryption-header-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-customer-key-destination-with-server-side-encryption-header-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject asking for a customer-key destination and an x-amz-server-side-encryption header
    is refused as incompatible and writes no copy; a copy under the customer key alone is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ssec-copy-")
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

    source = {"Bucket": bucket, "Key": "src/original.txt"}
    payload = b"bytes copied between keys\n"
    s3.put_object(Body=payload, **source)

    customer_key = hashlib.sha256(f"copy key {bucket}".encode()).digest()
    ssec = {"SSECustomerAlgorithm": "AES256", "SSECustomerKey": customer_key}

    s3.copy_object(Bucket=bucket, Key="dst/accepted.txt", CopySource=source, **ssec)
    head = s3.head_object(Bucket=bucket, Key="dst/accepted.txt", **ssec)
    assert head.get("SSECustomerAlgorithm") == "AES256", (
        f"the SSE-C copy reported SSECustomerAlgorithm {head.get('SSECustomerAlgorithm')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="dst/accepted.txt", **ssec)["Body"].read()
    assert body == payload, f"the SSE-C copy read back as {body!r}, expected {payload!r}"

    status, code, message = _refusal(
        lambda: s3.copy_object(
            Bucket=bucket, Key="dst/refused.txt", CopySource=source,
            ServerSideEncryption="AES256", **ssec,
        )
    )
    assert (code, message) == _CONFLICT, (
        f"SSE-C with an SSE header was refused with {(code, message)!r}, expected {_CONFLICT!r}"
    )
    assert status == 400, f"the conflicting CopyObject answered HTTP {status!r}, expected 400"

    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="dst/")
    copies = sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))
    assert copies == ["dst/accepted.txt"], (
        f"after the refused copy the destination prefix holds {copies!r}, expected only the accepted copy"
    )
    original = s3.get_object(**source)["Body"].read()
    assert original == payload, f"the copy source changed to {original!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
