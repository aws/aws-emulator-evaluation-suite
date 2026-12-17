"""get-object-legal-hold-of-an-absent-key-rejected-no-such-key."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-legal-hold-of-an-absent-key-rejected-no-such-key"
GROUP = "object-lock"
SERVICES = ["s3"]

_HELD = "evidence/held.bin"
_LATER = "evidence/arrives-later.bin"


def _rejection(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call should have been refused but returned {got!r}")


def _release_and_delete(s3, bucket: str, key: str, version: str) -> None:
    """Lift the version's legal hold, then delete the version; a gone bucket or version is done."""
    try:
        s3.put_object_legal_hold(Bucket=bucket, Key=key, VersionId=version,
                                 LegalHold={"Status": "OFF"})
        s3.delete_object(Bucket=bucket, Key=key, VersionId=version)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey", "NoSuchVersion"):
            raise


def _delete_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObjectLegalHold of a key absent from an Object Lock bucket is refused NoSuchKey, while a
    held object beside it reads ON; once the key is written its legal hold reads normally.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectLegalHold.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lhk-")
    spec = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    held = s3.put_object(Bucket=bucket, Key=_HELD, Body=b"exhibit A\n",
                         ObjectLockLegalHoldStatus="ON")
    ctx.on_cleanup(lambda v=held["VersionId"]: _release_and_delete(s3, bucket, _HELD, v))
    control = s3.get_object_legal_hold(Bucket=bucket, Key=_HELD)
    assert control["LegalHold"] == {"Status": "ON"}, (
        f"the held object's legal hold reads {control['LegalHold']!r}, expected Status ON"
    )

    got = _rejection(lambda: s3.get_object_legal_hold(Bucket=bucket, Key=_LATER))
    assert got == ("NoSuchKey", "The specified key does not exist.", 404), (
        f"GetObjectLegalHold of an absent key answered {got!r}"
    )
    listed = s3.list_object_versions(Bucket=bucket, Prefix=_LATER)
    assert [v["Key"] for v in listed.get("Versions", [])] == [], (
        f"the refused read left versions under the absent key: {listed.get('Versions')!r}"
    )
    after = s3.get_object_legal_hold(Bucket=bucket, Key=_HELD)
    assert after["LegalHold"] == {"Status": "ON"}, (
        f"the held object's legal hold changed to {after['LegalHold']!r} after the refusal"
    )

    later = s3.put_object(Bucket=bucket, Key=_LATER, Body=b"exhibit B\n",
                          ObjectLockLegalHoldStatus="OFF")
    ctx.on_cleanup(lambda v=later["VersionId"]: _release_and_delete(s3, bucket, _LATER, v))
    now = s3.get_object_legal_hold(Bucket=bucket, Key=_LATER)
    assert now["LegalHold"] == {"Status": "OFF"}, (
        f"the newly written key's legal hold reads {now['LegalHold']!r}, expected Status OFF"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
