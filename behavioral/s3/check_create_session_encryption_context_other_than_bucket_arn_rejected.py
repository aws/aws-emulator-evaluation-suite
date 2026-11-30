"""create-session-encryption-context-other-than-bucket-arn-rejected."""

from __future__ import annotations

import base64
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-encryption-context-other-than-bucket-arn-rejected"
GROUP = "directory-bucket-encryption"
SERVICES = ["s3"]

# Directory bucket names carry a Zonal AZ ID of the Region under test; these are the
# us-west-2 zones that serve directory buckets.
_ZONES = {"us-west-2": ["usw2-az1", "usw2-az3", "usw2-az4"]}
_CONTEXT_KEY = "aws:s3express:arn"


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _context(pairs: dict) -> str:
    return base64.b64encode(json.dumps(pairs).encode("utf-8")).decode("ascii")


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected CreateSession to be refused, it returned {result!r}")


def _new_key(ctx) -> str:
    kms = ctx.client("kms")
    key = kms.create_key(
        Description="sim2real directory bucket session key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]

    def _retire() -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, _retire)
    return key


def _new_directory_bucket(ctx, control) -> str:
    zones = _ZONES.get(ctx.region)
    assert zones, f"no directory bucket zone is listed for region {ctx.region!r}"
    base = ctx.unique_name("sim2real-sessctx-").lower().rstrip("-")
    failures = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            failures.append((zone, exc.response["Error"].get("Code")))
            continue
        return name
    raise AssertionError(f"no zone accepted a directory bucket: {failures!r}")


def _empty_and_delete(s3, control, bucket: str) -> None:
    """Delete the bucket's objects, then the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    # The key is retired after this returns, so wait until the bucket no longer answers.
    for _ in range(10):
        try:
            control.head_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("404", "NoSuchBucket", "NotFound"):
                return
            raise
        time.sleep(2.0)
    raise AssertionError("the directory bucket still answers HeadBucket after its delete")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CreateSession on an SSE-KMS directory bucket accepts an explicit encryption context only when
    it is the bucket's ARN; any other ARN is refused, and the bucket-ARN session writes with the key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-UsingKMSEncryption.html
    """
    _FAILED_TEARDOWNS.clear()
    s3 = ctx.client("s3")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    key_arn = _new_key(ctx)
    bucket = _new_directory_bucket(ctx, control)
    _on_cleanup(ctx, lambda: _empty_and_delete(s3, control, bucket))
    control.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": key_arn,
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )
    partition = key_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3express:{ctx.region}:{ctx.account}:bucket/{bucket}"
    other_name = bucket.replace("sim2real-sessctx-", "sim2real-sessctx-other-", 1)
    other_arn = f"arn:{partition}:s3express:{ctx.region}:{ctx.account}:bucket/{other_name}"

    def _session(arn: str):
        return control.create_session(
            Bucket=bucket,
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=key_arn,
            SSEKMSEncryptionContext=_context({_CONTEXT_KEY: arn}),
        )

    granted = _session(bucket_arn)
    creds = granted["Credentials"]
    assert creds.get("AccessKeyId") and creds.get("SessionToken"), (
        f"the bucket-ARN context session carried no credentials: {sorted(creds)!r}"
    )
    assert granted.get("ServerSideEncryption") == "aws:kms", (
        f"the session reported ServerSideEncryption {granted.get('ServerSideEncryption')!r}"
    )
    assert granted.get("SSEKMSKeyId") == key_arn, "the session reported a different SSEKMSKeyId"

    refused = _refusal(lambda: _session(other_arn))
    expected = (
        "InvalidRequest",
        "The SSE-KMS for this bucket only accepts bucket_ARN as the encryption context value.",
    )
    assert refused == expected, (
        f"a context naming another bucket's ARN answered {refused!r}, expected {expected!r}"
    )

    # Sign the Zonal calls with the granted session itself: its token travels as the
    # x-amz-s3session-token header, added before signing so the signature covers it.
    zonal = ctx.client(
        "s3",
        config=Config(s3={"disable_s3_express_session_auth": True}),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
        },
    )

    def _carry_session_token(request, **_) -> None:
        request.headers["x-amz-s3session-token"] = creds["SessionToken"]

    zonal.meta.events.register("before-sign.s3", _carry_session_token)

    body = b"zonal payload under the bucket key"
    zonal.put_object(Bucket=bucket, Key="ctx/object.bin", Body=body)
    head = zonal.head_object(Bucket=bucket, Key="ctx/object.bin")
    assert head.get("ServerSideEncryption") == "aws:kms", (
        f"the object was stored with {head.get('ServerSideEncryption')!r}, expected aws:kms"
    )
    assert head.get("SSEKMSKeyId") == key_arn, "the object names a different KMS key"
    got = zonal.get_object(Bucket=bucket, Key="ctx/object.bin")["Body"].read()
    assert got == body, f"the object read back as {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
