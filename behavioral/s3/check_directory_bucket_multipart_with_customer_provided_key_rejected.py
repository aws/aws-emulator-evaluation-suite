"""directory-bucket-multipart-with-customer-provided-key-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-multipart-with-customer-provided-key-rejected"
GROUP = "directory-bucket-encryption"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone, per Region; IDs name the same physical zone in every account.
_EXPRESS_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}
_PLAIN = "plain-upload.bin"
_CUSTOMER_KEYED = "customer-keyed-upload.bin"
_CUSTOMER_KEY = hashlib.sha256(b"customer-provided key for a refused upload").digest()
_REFUSAL = ("NotImplemented", "This bucket does not support server side encryption with a customer provided key.")


def _refusal(fn):
    """(code, message) of the error fn() raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {got.get('UploadId', got)!r}")


def _drop_bucket(admin, data, bucket):
    """Abort every open upload, delete every object, then the bucket; NoSuchBucket means gone."""
    try:
        for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        admin.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_directory_bucket(ctx, admin, data):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for Region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbssec-")
    errors = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            admin.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            errors.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=bucket: _drop_bucket(admin, data, b))
        return bucket
    raise AssertionError(f"no zone accepted a directory bucket: {errors!r}")


def _open_upload_keys(data, bucket):
    keys = []
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.extend(up["Key"] for up in page.get("Uploads") or [])
    return sorted(keys)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses a multipart upload that asks for a customer-provided key (SSE-C)
    and opens none, while the same upload without the key headers opens and completes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-high-performance.html
    """
    admin = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _new_directory_bucket(ctx, admin, data)

    got = _refusal(lambda: data.create_multipart_upload(
        Bucket=bucket, Key=_CUSTOMER_KEYED, SSECustomerAlgorithm="AES256",
        SSECustomerKey=base64.b64encode(_CUSTOMER_KEY).decode(),
        SSECustomerKeyMD5=base64.b64encode(hashlib.md5(_CUSTOMER_KEY).digest()).decode(),
    ))
    assert got == _REFUSAL, f"a multipart upload with SSE-C headers answered {got!r}, want {_REFUSAL!r}"

    upload_id = data.create_multipart_upload(Bucket=bucket, Key=_PLAIN)["UploadId"]
    open_keys = _open_upload_keys(data, bucket)
    assert open_keys == [_PLAIN], f"in-progress uploads were {open_keys!r}, want only {_PLAIN!r}"

    payload = b"bytes stored under the bucket default encryption\n" * 32
    part = data.upload_part(Bucket=bucket, Key=_PLAIN, UploadId=upload_id, PartNumber=1, Body=payload)
    data.complete_multipart_upload(
        Bucket=bucket, Key=_PLAIN, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]},
    )
    head = data.head_object(Bucket=bucket, Key=_PLAIN)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"the completed object reported ServerSideEncryption {head.get('ServerSideEncryption')!r}"
    )
    assert head.get("SSECustomerAlgorithm") is None, (
        f"the completed object reported SSECustomerAlgorithm {head.get('SSECustomerAlgorithm')!r}"
    )
    body = data.get_object(Bucket=bucket, Key=_PLAIN)["Body"].read()
    assert body == payload, f"the completed object holds {len(body)} bytes, want {len(payload)}"

    missing = _refusal(lambda: data.get_object(Bucket=bucket, Key=_CUSTOMER_KEYED))
    assert missing == ("NoSuchKey", "The specified key does not exist."), (
        f"a read of the refused key answered {missing!r}, want NoSuchKey"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
