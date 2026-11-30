
"""s3-pab-get-after-delete-rejected-no-such-configuration."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "s3-pab-get-after-delete-rejected-no-such-configuration"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]

#: S3's refusal of a bucket with no public access block document, exact code and message.
_NO_SUCH_PAB = ("NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeletePublicAccessBlock a read raises NoSuchPublicAccessBlockConfiguration, not four
    Falses, and a put/delete cycle returns to that same boundary every time, not just once."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-pab-del-")

    s3.delete_public_access_block(Bucket=bucket)
    first = _error(lambda: s3.get_public_access_block(Bucket=bucket))
    assert first == _NO_SUCH_PAB, (
        f"reading the block of a bucket whose block was deleted must raise "
        f"NoSuchPublicAccessBlockConfiguration; got {first!r}"
    )

    status = s3.delete_public_access_block(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"deleting an already-absent block must still succeed with 204; got {status!r}"

    _put_pab(s3, bucket, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)
    restored = _pab(s3, bucket)
    assert restored == {"BlockPublicAcls": False, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True}, (
        f"the control must re-create the block and read it back before the cycle is repeated; got "
        f"{restored!r}"
    )

    s3.delete_public_access_block(Bucket=bucket)
    second = _error(lambda: s3.get_public_access_block(Bucket=bucket))
    assert second == _NO_SUCH_PAB, (
        f"a second put/delete cycle must return to the same not-configured boundary, not a "
        f"leftover partial document; got {second!r}"
    )


def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise



_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _pab(s3, bucket: str) -> dict:
    """The bucket's PublicAccessBlockConfiguration document, exactly as returned."""
    return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]


def _put_pab(s3, bucket: str, **flags) -> None:
    """Write a PublicAccessBlockConfiguration carrying exactly the members passed."""
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(flags))



def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises when the call unexpectedly SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
