"""s3-website-hosting-put-rejected-for-routing-rules-without-an-index."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-for-routing-rules-without-an-index"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

#: The exact message AWS returns with this refusal.
_ROUTING_RULES_MSG = "A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RoutingRules with no IndexDocument are InvalidArgument, even though each rule is valid.

    Each routing rule is accepted on its own when an index suffix is present, so the refusal
    grades the cross-member rule rather than any rule's shape.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")

    # Positive control: a valid configuration on the same bucket is accepted and reads back.
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    before = _website(s3, bucket)
    assert before == {"IndexDocument": {"Suffix": "index.html"}}, (
        f"the positive control's index-only configuration must read back exactly; got {before!r}"
    )

    bad = {"RoutingRules": [{"Redirect": {"ReplaceKeyPrefixWith": "moved/"}}]}
    code, message = _error(lambda: s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=bad))
    assert code == "InvalidArgument", (
        f"PutBucketWebsite with routing rules but no IndexDocument must be refused with InvalidArgument; got {code!r} for {bad!r}"
    )
    assert message == _ROUTING_RULES_MSG, (
        f"the InvalidArgument refusal must carry the exact message {_ROUTING_RULES_MSG!r}; got {message!r}"
    )

    after = _website(s3, bucket)
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; before {before!r}, "
        f"after {after!r}"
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
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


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
