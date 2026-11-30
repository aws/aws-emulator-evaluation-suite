"""s3-website-hosting-put-rejected-for-an-error-document-without-an-index."""

from __future__ import annotations

import sys

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-for-an-error-document-without-an-index"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

#: The exact message AWS returns with this refusal.
_INDEX_MSG = "A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ErrorDocument with no IndexDocument is InvalidArgument: the index suffix is mandatory
    unless RedirectAllRequestsTo stands in for it, and a valid ErrorDocument does not excuse it.

    The refused write leaves the previously stored configuration unchanged.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")

    # Positive control: a valid configuration on the same bucket is accepted and reads back.
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    before = _website(s3, bucket)
    assert before == {"IndexDocument": {"Suffix": "index.html"}}, (
        f"the positive control's index-only configuration must read back exactly; got {before!r}"
    )

    bad = {"ErrorDocument": {"Key": "error.html"}}
    code, message = _error(lambda: s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=bad))
    assert code == "InvalidArgument", (
        f"PutBucketWebsite with an ErrorDocument but no IndexDocument must be refused with InvalidArgument; got {code!r} for {bad!r}"
    )
    assert message == _INDEX_MSG, (
        f"the InvalidArgument refusal must carry the exact message {_INDEX_MSG!r}; got {message!r}"
    )

    after = _website(s3, bucket)
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; before {before!r}, "
        f"after {after!r}"
    )


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
