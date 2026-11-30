"""dsse-kms-put-with-customer-key-id-encrypts-under-that-key."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dsse-kms-put-with-customer-key-id-encrypts-under-that-key"
GROUP = "object-encryption"
SERVICES = ["s3"]

_DSSE = "aws:kms:dsse"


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DSSE-KMS PutObject naming a customer managed key by key id stores the object under that key.

    Two objects written under two different keys each report their own key ARN on write, head and read.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-dsse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    first = _customer_key(ctx, kms)
    second = _customer_key(ctx, kms)
    assert first["KeyId"] != second["KeyId"], "two CreateKey calls returned the same key id"

    bucket = _own_bucket(ctx, s3)
    payloads = {"first.bin": (first, b"dual-layer payload one\n" * 64),
                "second.bin": (second, b"dual-layer payload two\n" * 96)}

    for key, (meta, body) in payloads.items():
        put = s3.put_object(Bucket=bucket, Key=key, Body=body,
                            ServerSideEncryption=_DSSE, SSEKMSKeyId=meta["KeyId"])
        seen = (put.get("ServerSideEncryption"), put.get("SSEKMSKeyId"))
        assert seen == (_DSSE, meta["Arn"]), (
            f"PutObject {key!r} under a key id must answer ({_DSSE!r}, the key's ARN); got "
            f"algorithm {seen[0]!r}, ARN matches {seen[1] == meta['Arn']}"
        )

    for key, (meta, body) in payloads.items():
        head = s3.head_object(Bucket=bucket, Key=key)
        seen = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"), head["ContentLength"])
        assert seen == (_DSSE, meta["Arn"], len(body)), (
            f"HeadObject {key!r} must report {_DSSE!r}, its own key ARN and {len(body)} bytes; got "
            f"algorithm {seen[0]!r}, ARN matches {seen[1] == meta['Arn']}, length {seen[2]!r}"
        )
        got = s3.get_object(Bucket=bucket, Key=key)
        data = got["Body"].read()
        assert data == body, f"GetObject {key!r} returned {len(data)} bytes that differ from the {len(body)} written"
        assert (got.get("ServerSideEncryption"), got.get("SSEKMSKeyId")) == (_DSSE, meta["Arn"]), (
            f"GetObject {key!r} must carry {_DSSE!r} and its own key ARN; got "
            f"{got.get('ServerSideEncryption')!r}, ARN matches {got.get('SSEKMSKeyId') == meta['Arn']}"
        )


def _customer_key(ctx, kms) -> dict:
    """A new symmetric customer managed key, scheduled for deletion when the check ends."""
    meta = kms.create_key(
        Description=ctx.unique_name("sim2real-dsse-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, lambda kid=meta["KeyId"]: _retire_key(kms, kid))
    return meta


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the shortest window; only NotFoundException counts as gone."""
    try:
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _own_bucket(ctx, s3) -> str:
    """Create and tag a bucket for this check; its emptying and deletion run before the keys retire."""
    name = ctx.unique_name("sim2real-dsse-")
    args = {"Bucket": name}
    # CreateBucket refuses a LocationConstraint naming us-east-1, the default Region.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    _on_cleanup(ctx, lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, name: str) -> None:
    """Remove every object in the bucket and then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"DeleteObjects kept {len(errors)} object(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
