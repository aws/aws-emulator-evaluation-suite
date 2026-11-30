"""ssec-algorithm-other-than-aes256-rejected-and-object-kept."""
from __future__ import annotations

import base64
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ssec-algorithm-other-than-aes256-rejected-and-object-kept'
GROUP = 'customer-provided-keys'
SERVICES = ['s3']

_UNSUPPORTED = (
    "InvalidEncryptionAlgorithmError",
    "The Encryption request you specified is not valid. Supported value: AES256.",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _gone(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _pending_uploads(s3, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.extend(u["Key"] for u in page.get("Uploads", []))
    return keys


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With customer-provided keys allowed, S3 accepts only the AES256 algorithm: AES128 on a
    put, a get or a multipart start is refused, and the stored object keeps its first bytes.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-ssec-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
            "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
        }]},
    )

    customer_key = hashlib.sha256(bucket.encode()).digest()
    original = b"first write, sealed with the customer key\n"
    key = "sealed/report.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=original,
                  SSECustomerAlgorithm="AES256", SSECustomerKey=customer_key)
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    got = _refusal(lambda: s3.put_object(
        Bucket=bucket, Key=key, Body=b"overwrite attempt\n",
        SSECustomerAlgorithm="AES128", SSECustomerKey=customer_key))
    assert got == _UNSUPPORTED, f"a put naming AES128 answered {got!r}, expected {_UNSUPPORTED!r}"

    got = _refusal(lambda: s3.get_object(
        Bucket=bucket, Key=key, SSECustomerAlgorithm="AES128", SSECustomerKey=customer_key))
    assert got == _UNSUPPORTED, f"a get naming AES128 answered {got!r}, expected {_UNSUPPORTED!r}"

    got = _refusal(lambda: s3.create_multipart_upload(
        Bucket=bucket, Key="sealed/parts.bin",
        SSECustomerAlgorithm="AES128", SSECustomerKey=customer_key))
    assert got == _UNSUPPORTED, (
        f"a multipart start naming AES128 answered {got!r}, expected {_UNSUPPORTED!r}"
    )
    pending = _pending_uploads(s3, bucket)
    assert pending == [], f"the refused multipart start left uploads for {pending!r}"

    read = s3.get_object(Bucket=bucket, Key=key,
                         SSECustomerAlgorithm="AES256", SSECustomerKey=customer_key)
    body = read["Body"].read()
    assert body == original, f"the object now holds {body!r}, expected the first write {original!r}"
    assert read["SSECustomerAlgorithm"] == "AES256", (
        f"the object reports SSECustomerAlgorithm {read.get('SSECustomerAlgorithm')!r}, expected 'AES256'"
    )
    expected_md5 = hashlib.md5(customer_key).digest()
    assert read["SSECustomerKeyMD5"] == base64.b64encode(expected_md5).decode(), (
        "the object's SSECustomerKeyMD5 does not match the MD5 of the key it was written with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
