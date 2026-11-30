"""create-session-kms-override-on-sse-s3-directory-bucket-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-kms-override-on-sse-s3-directory-bucket-rejected"
GROUP = "encryption"
SERVICES = ["s3"]

# A directory bucket is placed in one Availability Zone, named by its AZ ID; these are the zone IDs
# that serve directory buckets in each Region, so the literals are Region data, not a pinned Region.
_DIRECTORY_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_KMS_OVER_SSE_S3 = (
    "InvalidRequest",
    "Default Server Side Encryption of Bucket does not specify KMS but request header specifies KMS.",
)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("Credentials", None)
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _zonal_bucket(ctx, control, data) -> str:
    """Create a directory bucket in the first zone of the Region that accepts it, with its teardown."""
    stem = ctx.unique_name("sim2real-csk-").lower().rstrip("-")
    refused = []
    for zone in _DIRECTORY_ZONES.get(ctx.region, ()):
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refused.append(f"{zone}: {exc.response['Error']['Code']}")
            continue
        ctx.on_cleanup(lambda b=name: _drop_bucket(control, data, b))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refused!r}")


def _drop_bucket(control, data, bucket: str) -> None:
    """Delete every object, then the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                data.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateSession on an SSE-S3 directory bucket refuses an SSE-KMS override with InvalidRequest,
    while the matching AES256 session is granted and objects keep the bucket's SSE-S3 default.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-specifying-kms-encryption.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateSession.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _zonal_bucket(ctx, control, data)

    default = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    algorithms = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in default["Rules"]]
    assert algorithms == ["AES256"], f"a new directory bucket's default encryption read {algorithms!r}"

    # The legal neighbour: naming the bucket's own default algorithm is accepted.
    matching = data.create_session(Bucket=bucket, ServerSideEncryption="AES256")
    assert matching.get("ServerSideEncryption") == "AES256", (
        f"an AES256 session reported ServerSideEncryption {matching.get('ServerSideEncryption')!r}"
    )

    got = _refusal(lambda: data.create_session(Bucket=bucket, ServerSideEncryption="aws:kms"))
    assert got == _KMS_OVER_SSE_S3, f"an SSE-KMS session on an SSE-S3 bucket answered {got!r}"

    after = control.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    after_algorithms = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in after["Rules"]]
    assert after_algorithms == ["AES256"], (
        f"the refused session changed the bucket default to {after_algorithms!r}"
    )

    key = "ledger/entry.txt"
    body = b"zonal entry written under the bucket default"
    data.put_object(Bucket=bucket, Key=key, Body=body)
    head = data.head_object(Bucket=bucket, Key=key)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"an object written after the refusal is stored with {head.get('ServerSideEncryption')!r}"
    )
    read = data.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert read == body, f"the object read back {read!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
