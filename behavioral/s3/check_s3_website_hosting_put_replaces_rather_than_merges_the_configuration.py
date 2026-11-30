"""s3-website-hosting-put-replaces-rather-than-merges-the-configuration."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-replaces-rather-than-merges-the-configuration"
GROUP = "website-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A second PutBucketWebsite replaces the whole document, member by member: one it omits
    disappears even where another it re-states survives, and a list it re-states is swapped
    wholesale rather than merged element-wise with the one it replaces.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")
    first = {"IndexDocument": {"Suffix": "index.html"}, "ErrorDocument": {"Key": "error.html"},
             "RoutingRules": [{"Condition": {"KeyPrefixEquals": "old/"},
                               "Redirect": {"ReplaceKeyPrefixWith": "moved/"}}]}
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=first)
    got1 = _website(s3, bucket)
    assert got1 == first, f"the first document must read back as written; got {got1!r}"

    second = {"IndexDocument": {"Suffix": "default.html"},
              "RoutingRules": [{"Condition": {"KeyPrefixEquals": "legacy/"},
                                "Redirect": {"ReplaceKeyPrefixWith": "archive/"}}]}
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=second)
    got2 = _website(s3, bucket)
    assert got2 == second, (
        f"the second put must REPLACE the document — ErrorDocument gone even though RoutingRules "
        f"was re-stated, and RoutingRules holding only the second put's rule rather than both; "
        f"got {got2!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
