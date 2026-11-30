"""s3-website-hosting-put-rejected-with-no-such-bucket-for-a-missing-bucket."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-with-no-such-bucket-for-a-missing-bucket"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

#: RoutingRules alone, with no IndexDocument and no RedirectAllRequestsTo, is invalid on its own.
_ROUTING_RULES_MSG = "A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketWebsite on a missing bucket is NoSuchBucket even with a body that is itself
    invalid: bucket existence is checked before the body. The refused put leaves the bucket
    absent from the listing, and a valid body still succeeds once the bucket exists.
    """
    s3 = ctx.client("s3")
    real = _new_bucket(ctx, s3, "sim2real-scn-web-")
    missing = real + "-absent"
    bad_cfg = {"RoutingRules": [{"Redirect": {"ReplaceKeyPrefixWith": "moved/"}}]}

    control = _error(lambda: s3.put_bucket_website(Bucket=real, WebsiteConfiguration=bad_cfg))
    assert control == ("InvalidArgument", _ROUTING_RULES_MSG), (
        f"routing rules with no index document must be InvalidArgument {_ROUTING_RULES_MSG!r} "
        f"against the bucket that exists, so the missing-bucket case below breaks only the "
        f"bucket; got {control!r}"
    )

    err = _error(lambda: s3.put_bucket_website(Bucket=missing, WebsiteConfiguration=bad_cfg))
    assert err == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"PutBucketWebsite on the nonexistent bucket {missing!r} must be NoSuchBucket even "
        f"carrying the same invalid body that is InvalidArgument against an existing bucket, "
        f"because bucket existence is checked first; got {err!r}"
    )
    listed = _bucket_names_with_prefix(s3, missing)
    assert listed == [], f"the refused put must not have created {missing!r}; ListBuckets shows {listed!r}"

    cfg = {"IndexDocument": {"Suffix": "index.html"}}
    s3.put_bucket_website(Bucket=real, WebsiteConfiguration=cfg)
    got = _website(s3, real)
    assert got == cfg, f"the positive control put on {real!r} must read back {cfg!r}; got {got!r}"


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


def _error(fn) -> tuple[str, str]:
    """Call fn(); return the ClientError (Code, Message). An unexpected success raises.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _bucket_names_with_prefix(s3, prefix: str, page_size: int | None = None) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken; in listing order.

    The account is shared across concurrent checks, so the walk is narrowed server-side by Prefix
    and still paginated: a Prefix narrows a page without bounding it.
    """
    names: list[str] = []
    kwargs = {"Prefix": prefix}
    if page_size:
        kwargs["MaxBuckets"] = page_size
    while True:
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names
        kwargs["ContinuationToken"] = token


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
