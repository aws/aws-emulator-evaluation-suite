"""put-object-body-altered-after-signing-rejected-and-nothing-stored."""
from __future__ import annotations

import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-body-altered-after-signing-rejected-and-nothing-stored"
GROUP = "payload-integrity"
SERVICES = ["s3"]

_SIGNED = b"invoice 2291 | net 30 | total 1840.00 EUR\n" * 8
_SENT = _SIGNED.replace(b"1840.00", b"9840.00")


def _refusal(fn):
    """(status, Error dict) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], exc.response["Error"]
    raise AssertionError(f"expected the request to be refused, it succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket):
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A PutObject whose body differs from the SHA-256 it signed in x-amz-content-sha256 is refused
    with XAmzContentSHA256Mismatch naming both digests, and neither creates nor overwrites the key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    """
    s3 = ctx.client(
        "s3",
        config=Config(
            request_checksum_calculation="when_required",
            s3={"payload_signing_enabled": True},
        ),
    )
    bucket = ctx.unique_name("sim2real-behav-s3sha-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    swap = {"on": False}

    def _alter_body(request, **_):
        if swap["on"]:
            request.body = _SENT

    s3.meta.events.register("before-send.s3.PutObject", _alter_body)
    key = "invoices/2291.txt"
    signed_hex = hashlib.sha256(_SIGNED).hexdigest()
    sent_hex = hashlib.sha256(_SENT).hexdigest()
    assert len(_SENT) == len(_SIGNED) and signed_hex != sent_hex, "the altered body must keep its length"

    swap["on"] = True
    status, err = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_SIGNED))
    swap["on"] = False
    got = (status, err.get("Code"), err.get("Message"))
    assert got == (
        400,
        "XAmzContentSHA256Mismatch",
        "The provided 'x-amz-content-sha256' header does not match what was computed.",
    ), f"an altered body was answered {got!r}"
    digests = (err.get("ClientComputedContentSHA256"), err.get("S3ComputedContentSHA256"))
    assert digests == (signed_hex, sent_hex), (
        f"the refusal must name the signed digest and the digest of the bytes received; "
        f"expected {(signed_hex, sent_hex)!r}, got {digests!r}"
    )

    status, err = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert (status, err.get("Code")) == (404, "404"), (
        f"the refused upload must store nothing, HeadObject answered {(status, err.get('Code'))!r}"
    )

    put = s3.put_object(Bucket=bucket, Key=key, Body=_SIGNED)
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == _SIGNED, f"the unaltered upload stored {stored[:60]!r}, expected the signed bytes"

    swap["on"] = True
    status, err = _refusal(lambda: s3.put_object(Bucket=bucket, Key=key, Body=_SIGNED))
    swap["on"] = False
    got = (status, err.get("Code"), err.get("Message"))
    assert got == (
        400,
        "XAmzContentSHA256Mismatch",
        "The provided 'x-amz-content-sha256' header does not match what was computed.",
    ), f"an altered overwrite was answered {got!r}"
    after = s3.get_object(Bucket=bucket, Key=key)
    assert after["ETag"] == put["ETag"] and after["Body"].read() == _SIGNED, (
        f"a refused overwrite must leave the stored object as it was; ETag {after['ETag']!r} "
        f"against {put['ETag']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
