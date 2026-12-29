"""put-object-without-a-checksum-into-a-default-retention-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib
import time
from datetime import timedelta

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-without-a-checksum-into-a-default-retention-bucket-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_NEEDS_INTEGRITY = (
    "InvalidRequest",
    "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with "
    "Object Lock parameters",
)


def _guarded(fn, *missing: str):
    """Teardown wrapper: ``fn()`` raising anything except ``missing`` codes propagates."""

    def _inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _inner


def _denied(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; if it succeeds, raise with its answer."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the upload was expected to be refused and returned {resp!r}")


def _version_ids(s3, bucket: str, key: str) -> list:
    out = []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        out += [v["VersionId"] for v in page.get("Versions", []) if v["Key"] == key]
        out += [m["VersionId"] for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return out


def _purge(s3, bucket: str) -> None:
    """Remove every version under governance bypass, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_default_rule(ctx, s3, bucket: str) -> dict:
    """The bucket's default retention once a read shows it; raises when it never does."""
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 300.0) - 60.0))
    while True:
        conf = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
        rule = conf.get("Rule", {}).get("DefaultRetention")
        if rule:
            return rule
        if time.monotonic() > deadline:
            raise AssertionError(f"the default retention never appeared; the bucket reads {conf!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A plain upload into a bucket whose default Object Lock retention applies to it is refused
    without Content-MD5 or a checksum and stores nothing; with Content-MD5 it is stored and retained.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    """
    s3 = ctx.client("s3")
    # Only send a checksum when the operation itself requires one.
    bare = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    bucket = ctx.unique_name("sim2real-dret").lower().replace("_", "-")
    spec = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
    })
    rule = _await_default_rule(ctx, s3, bucket)
    assert rule == {"Mode": "GOVERNANCE", "Days": 1}, f"the bucket's default retention reads {rule!r}"

    key, data = "ledger/entry.json", b'{"entry": 1}'
    got = _denied(lambda: bare.put_object(Bucket=bucket, Key=key, Body=data))
    assert got == _NEEDS_INTEGRITY, (
        f"an upload with no checksum gave {got!r}, expected {_NEEDS_INTEGRITY!r}"
    )
    left = _version_ids(s3, bucket, key)
    assert left == [], f"the refused upload left {len(left)} version(s) under its key"

    # Control: Object Lock enabled with no default retention accepts the same bare upload.
    plain = ctx.unique_name("sim2real-nret").lower().replace("_", "-")
    s3.create_bucket(**{**spec, "Bucket": plain})
    ctx.on_cleanup(lambda: _purge(s3, plain))
    conf = s3.get_object_lock_configuration(Bucket=plain)["ObjectLockConfiguration"]
    assert conf == {"ObjectLockEnabled": "Enabled"}, (
        f"the bucket with no default retention reads its lock configuration as {conf!r}"
    )
    loose = bare.put_object(Bucket=plain, Key=key, Body=data)
    loose_id = loose.get("VersionId")
    assert isinstance(loose_id, str) and loose_id not in ("", "null"), (
        f"the bare upload with no default retention returned a version id of "
        f"{len(str(loose_id))} chars ({type(loose_id).__name__})"
    )
    loose_head = s3.head_object(Bucket=plain, Key=key, VersionId=loose_id)
    assert "ObjectLockMode" not in loose_head, (
        f"with no default retention the upload is locked {loose_head['ObjectLockMode']!r}"
    )
    loose_ids = _version_ids(s3, plain, key)
    assert loose_ids == [loose_id], (
        f"the bucket with no default retention holds {len(loose_ids)} version(s), expected 1"
    )

    md5 = base64.b64encode(hashlib.md5(data).digest()).decode()
    put = bare.put_object(Bucket=bucket, Key=key, Body=data, ContentMD5=md5)
    version = put.get("VersionId")
    assert isinstance(version, str) and version not in ("", "null"), (
        f"the upload with Content-MD5 returned a version id of {len(str(version))} chars "
        f"({type(version).__name__})"
    )
    head = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"the upload with Content-MD5 carries lock mode {head.get('ObjectLockMode')!r}"
    )
    until = head.get("ObjectLockRetainUntilDate")
    assert until is not None, f"the upload with Content-MD5 has no retain-until date: {sorted(head)!r}"
    held = until - head["LastModified"]
    assert timedelta(hours=23) <= held <= timedelta(hours=25), (
        f"the default 1-day retention holds the object for {held}, not about one day"
    )
    stored = _version_ids(s3, bucket, key)
    assert stored == [version], f"the key holds {len(stored)} version(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
