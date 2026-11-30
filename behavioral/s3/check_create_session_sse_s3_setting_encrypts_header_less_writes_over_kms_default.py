"""create-session-sse-s3-setting-encrypts-header-less-writes-over-kms-default."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-sse-s3-setting-encrypts-header-less-writes-over-kms-default"
GROUP = "directory_buckets"
SERVICES = ["s3"]

# Zone IDs that host S3 Express One Zone in us-west-2 (the guide's Endpoints table); zone IDs name
# the same physical zone in every account.
_EXPRESS_ZONES = ("usw2-az1", "usw2-az3", "usw2-az4")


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


def _control(ctx):
    """Client for bucket-level calls on a directory bucket, which need no S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _ignore(code: str, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _retire_key(kms, key_id: str) -> None:
    _ignore("NotFoundException", lambda: _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7))


def _remove_bucket(ctx, ctl, data, name: str) -> None:
    """Empty and delete the bucket, then wait until HeadBucket no longer finds it."""
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=name):
        for item in page.get("Contents", []):
            data.delete_object(Bucket=name, Key=item["Key"])
    _ignore("NoSuchBucket", lambda: ctl.delete_bucket(Bucket=name))
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 10.0))
    while time.monotonic() < deadline:
        try:
            ctl.head_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("404", "NoSuchBucket"):
                return
            raise
        time.sleep(2)
    raise AssertionError(f"directory bucket {name!r} still answers HeadBucket after its delete")


def _make_bucket(ctx, ctl, data) -> str:
    base = ctx.unique_name("sim2real-sse-")
    last = None
    for zone in _EXPRESS_ZONES:
        name = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
            })
        except ClientError as exc:
            last = exc.response["Error"]
            continue
        _on_cleanup(ctx, lambda n=name: _remove_bucket(ctx, ctl, data, n))
        return name
    raise AssertionError(f"no zone in {_EXPRESS_ZONES!r} accepted a directory bucket: {last!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A session created with SSE-S3 encrypts header-less writes with SSE-S3 even though the
    bucket defaults to SSE-KMS, while a session created without settings uses the bucket's key.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateSession.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ctl = _control(ctx)
    default_s3 = ctx.client("s3")

    key_arn = kms.create_key(
        Description="sim2real directory bucket default encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=key_arn: _retire_key(kms, k))

    bucket = _make_bucket(ctx, ctl, default_s3)
    ctl.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn},
        "BucketKeyEnabled": True,
    }]})

    plain = default_s3.create_session(Bucket=bucket)
    assert (plain.get("ServerSideEncryption"), plain.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        "a session without settings should carry the bucket default (aws:kms, its key); got "
        f"{plain.get('ServerSideEncryption')!r} with a key id equal to it: {plain.get('SSEKMSKeyId') == key_arn}"
    )

    # A client of its own (a distinct config), whose every CreateSession, the SDK's own included,
    # asks for SSE-S3; the default client keeps its own sessions.
    sse_s3 = ctx.client("s3", config=Config(tcp_keepalive=True))
    sse_s3.meta.events.register(
        "provide-client-params.s3.CreateSession",
        lambda params, **_: params.update(ServerSideEncryption="AES256"),
    )
    chosen = sse_s3.create_session(Bucket=bucket)
    assert chosen.get("ServerSideEncryption") == "AES256", (
        f"a session requested with AES256 reported {chosen.get('ServerSideEncryption')!r}"
    )
    assert "SSEKMSKeyId" not in chosen, "an SSE-S3 session still names a KMS key"

    default_s3.put_object(Bucket=bucket, Key="by-default-session", Body=b"kms-protected")
    sse_s3.put_object(Bucket=bucket, Key="by-sse-s3-session", Body=b"s3-protected")

    kms_head = default_s3.head_object(Bucket=bucket, Key="by-default-session")
    assert (kms_head.get("ServerSideEncryption"), kms_head.get("SSEKMSKeyId")) == ("aws:kms", key_arn), (
        f"the default-session object is encrypted with {kms_head.get('ServerSideEncryption')!r}, "
        "expected aws:kms under the bucket's key"
    )

    s3_head = default_s3.head_object(Bucket=bucket, Key="by-sse-s3-session")
    assert s3_head.get("ServerSideEncryption") == "AES256", (
        f"the object written in the SSE-S3 session is encrypted with "
        f"{s3_head.get('ServerSideEncryption')!r}, expected AES256 from the session"
    )
    assert "SSEKMSKeyId" not in s3_head, "the SSE-S3 session's object reports a KMS key"

    body = default_s3.get_object(Bucket=bucket, Key="by-sse-s3-session")["Body"].read()
    assert body == b"s3-protected", f"reading the SSE-S3 object back returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
