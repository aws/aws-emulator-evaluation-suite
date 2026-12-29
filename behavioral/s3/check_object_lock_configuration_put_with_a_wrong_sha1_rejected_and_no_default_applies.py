"""object-lock-configuration-put-with-a-wrong-sha1-rejected-and-no-default-applies."""
from __future__ import annotations

import base64
import hashlib
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-configuration-put-with-a-wrong-sha1-rejected-and-no-default-applies"
GROUP = "request-checksums"
SERVICES = ["s3"]

_SHA1_HEADER = "x-amz-checksum-sha1"
_RULE = {"ObjectLockEnabled": "Enabled",
         "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}}


def _sha1_of(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode("ascii")


def _sha1_of_truncated_body(request, **_):
    """Put the SHA-1 of the body minus its last byte in the header, so it covers other bytes."""
    if _SHA1_HEADER not in request.headers:
        raise AssertionError(f"PutObjectLockConfiguration had no {_SHA1_HEADER} header")
    body = request.body if isinstance(request.body, bytes) else request.body.encode()
    del request.headers[_SHA1_HEADER]
    request.headers[_SHA1_HEADER] = _sha1_of(body[:-1])


def _rejection(call) -> tuple:
    """``(code, message, status)`` of the refusal; an accepted call raises AssertionError."""
    try:
        resp = call()
    except ClientError as exc:
        return (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"the request was accepted, expected a refusal: {resp!r}")


def _empty_then_delete(s3, bucket: str) -> None:
    """Remove each version (bypassing GOVERNANCE defaults) and the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutObjectLockConfiguration whose SHA-1 does not cover its body is refused with BadDigest
    and sets no default retention on new objects; the true SHA-1 sets one that new objects inherit.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-olcsha1-").lower()
    req = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    hook = "before-sign.s3.PutObjectLockConfiguration"
    s3.meta.events.register(hook, _sha1_of_truncated_body)
    try:
        got = _rejection(lambda: s3.put_object_lock_configuration(
            Bucket=bucket, ObjectLockConfiguration=_RULE, ChecksumAlgorithm="SHA1",
        ))
    finally:
        s3.meta.events.unregister(hook, _sha1_of_truncated_body)
    want = ("BadDigest", "The SHA1 you specified did not match the calculated checksum.", 400)
    assert got == want, f"a lock configuration with a wrong SHA-1 answered {got!r}, want {want!r}"

    before = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert before == {"ObjectLockEnabled": "Enabled"}, (
        f"after the refusal the bucket's lock configuration reads {before!r}, want no Rule"
    )
    plain = s3.put_object(Bucket=bucket, Key="drafts/before.txt", Body=b"written before the rule")
    head = s3.head_object(Bucket=bucket, Key="drafts/before.txt", VersionId=plain["VersionId"])
    assert "ObjectLockMode" not in head, (
        f"an object written after the refused rule carries ObjectLockMode {head.get('ObjectLockMode')!r}"
    )

    s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration=_RULE, ChecksumAlgorithm="SHA1",
    )
    # Bucket configuration may reach every reader late: poll the read-back and the inherited mode.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 300.0) - 90.0))
    after = None
    while True:
        after = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
        if after == _RULE or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert after == _RULE, f"the accepted lock configuration reads back {after!r}, sent {_RULE!r}"

    for _attempt in range(10):
        written_at = datetime.now(timezone.utc)
        ruled = s3.put_object(Bucket=bucket, Key="drafts/after.txt", Body=b"written under the rule")
        inherited = s3.head_object(Bucket=bucket, Key="drafts/after.txt",
                                   VersionId=ruled["VersionId"])
        if inherited.get("ObjectLockMode") == "GOVERNANCE" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert inherited.get("ObjectLockMode") == "GOVERNANCE", (
        f"an object written under the rule carries ObjectLockMode {inherited.get('ObjectLockMode')!r}"
    )
    retain = inherited.get("ObjectLockRetainUntilDate")
    assert isinstance(retain, datetime), (
        f"the inheriting object reports retain-until {retain!r}; head keys {sorted(inherited)!r}"
    )
    # Days=1 puts the retain-until date one day after the write; allow an hour either side.
    span = retain - written_at
    assert timedelta(hours=23) <= span <= timedelta(hours=25), (
        f"the inherited retain-until date {retain.isoformat()} is {span} after the write, want about 1 day"
    )
    refused = _rejection(lambda: s3.delete_object(
        Bucket=bucket, Key="drafts/after.txt", VersionId=ruled["VersionId"]))
    protected = ("AccessDenied", "Access Denied because object protected by object lock.", 403)
    assert refused == protected, f"deleting the defaulted version answered {refused!r}, want {protected!r}"
    s3.delete_object(Bucket=bucket, Key="drafts/before.txt", VersionId=plain["VersionId"])
    gone = _rejection(lambda: s3.head_object(
        Bucket=bucket, Key="drafts/before.txt", VersionId=plain["VersionId"]))
    assert gone[2] == 404, f"the unretained version still answers HeadObject with {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
