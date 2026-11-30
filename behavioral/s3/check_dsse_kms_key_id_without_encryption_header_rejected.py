"""dsse-kms-key-id-without-encryption-header-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dsse-kms-key-id-without-encryption-header-rejected"
GROUP = "object-encryption"
SERVICES = ["s3"]

_DSSE = "aws:kms:dsse"
_NEEDS_HEADER = (
    "InvalidArgument",
    "Server Side Encryption with AWS KMS managed key requires HTTP header "
    "x-amz-server-side-encryption : aws:kms",
)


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutObject carrying a customer key id but no x-amz-server-side-encryption header is refused.

    The key id only selects a key alongside aws:kms:dsse, which the same request then stores under it.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/specifying-dsse-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    key = _customer_key(ctx, kms)
    bucket = _own_bucket(ctx, s3)
    body = b"key id alone selects nothing\n"

    refused = _refusal(lambda: s3.put_object(Bucket=bucket, Key="bare-key-id.bin", Body=body,
                                             SSEKMSKeyId=key["KeyId"]))
    assert refused == _NEEDS_HEADER, (
        f"a key id without the encryption header must be refused {_NEEDS_HEADER!r}; got {refused!r}"
    )
    missing = _refusal(lambda: s3.head_object(Bucket=bucket, Key="bare-key-id.bin"))
    assert missing[0] == "404", f"the refused PutObject must store nothing; HeadObject answered {missing!r}"

    # The legal neighbour: the same key id beside the DSSE-KMS header is accepted and applied.
    s3.put_object(Bucket=bucket, Key="bare-key-id.bin", Body=body,
                  ServerSideEncryption=_DSSE, SSEKMSKeyId=key["KeyId"])
    head = s3.head_object(Bucket=bucket, Key="bare-key-id.bin")
    assert (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId")) == (_DSSE, key["Arn"]), (
        f"with the header the object must be stored under {_DSSE!r} and the named key; got "
        f"{head.get('ServerSideEncryption')!r}, ARN matches {head.get('SSEKMSKeyId') == key['Arn']}"
    )
    data = s3.get_object(Bucket=bucket, Key="bare-key-id.bin")["Body"].read()
    assert data == body, f"GetObject returned {data!r}, not the {len(body)} bytes written"


def _refusal(call) -> tuple:
    """The (code, message) pair ``call`` is refused with; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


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
    """Create and tag a bucket for this check; its emptying and deletion run before the key retires."""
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
