"""s3-website-hosting-get-rejected-with-no-such-bucket-for-a-missing-bucket."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-get-rejected-with-no-such-bucket-for-a-missing-bucket"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

_NO_SUCH_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_NO_WEBSITE_CONFIGURATION = (
    "NoSuchWebsiteConfiguration",
    "The specified bucket does not have a website configuration",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketWebsite on a bucket that does not exist is NoSuchBucket, not NoSuchWebsiteConfiguration,
    so the two absences stay distinguishable; graded beside an existing unconfigured bucket that must
    answer the other code with its own message.
    """
    s3 = ctx.client("s3")
    real = _new_bucket(ctx, s3, "sim2real-scn-web-")
    missing = real + "-absent"

    err = _err(lambda: s3.get_bucket_website(Bucket=missing))
    assert err == _NO_SUCH_BUCKET, (
        f"GetBucketWebsite on the nonexistent bucket {missing!r} must be {_NO_SUCH_BUCKET!r}; got {err!r}"
    )
    control = _err(lambda: s3.get_bucket_website(Bucket=real))
    assert control == _NO_WEBSITE_CONFIGURATION, (
        f"the control — an existing bucket with no website — must answer {_NO_WEBSITE_CONFIGURATION!r}; "
        f"got {control!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"},
                             {"Key": "sim2real:check", "Value": CHECK}]},
    )
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket. TEARDOWN ONLY."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _err(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
