"""s3-pab-get-put-and-delete-on-a-missing-bucket-rejected-no-such-bucket."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "s3-pab-get-put-and-delete-on-a-missing-bucket-rejected-no-such-bucket"
GROUP = "public-access-block-rejected"
SERVICES = ["s3"]

#: S3's refusal of any public-access-block op against a bucket that was never created.
_NO_SUCH_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Get, Put and Delete of the public access block on a never-created bucket are all NoSuchBucket.

    The positive control reads back a full block on a bucket that does exist, so the ghost's
    rejection is known to mean "gone", not "this target rejects everything".
    """
    s3 = ctx.client("s3")
    real = _new_bucket(ctx, s3, "sim2real-scn-pab-real-")
    ghost = ctx.unique_name("sim2real-scn-pab-ghost-")

    errors = {
        "get": _rejection(lambda: s3.get_public_access_block(Bucket=ghost)),
        "put": _rejection(lambda: _put_pab(s3, ghost, BlockPublicAcls=True, IgnorePublicAcls=True,
                                           BlockPublicPolicy=True, RestrictPublicBuckets=True)),
        "delete": _rejection(lambda: s3.delete_public_access_block(Bucket=ghost)),
    }
    for op, err in errors.items():
        assert err == _NO_SUCH_BUCKET, (
            f"{op}PublicAccessBlock on a bucket that was never created must raise NoSuchBucket "
            f"with S3's own message; got {err!r}"
        )
    assert _pab(s3, real) == {f: True for f in _FLAGS}, (
        "the positive control must read a full block on the bucket that does exist"
    )


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
