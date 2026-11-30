"""s3-website-hosting-routing-rules-round-trip-in-order-with-nested-members."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-website-hosting-routing-rules-round-trip-in-order-with-nested-members"
GROUP = "website-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Routing rules read back in declared order, each Condition and Redirect intact and unpadded.

    A rule with only a prefix condition must gain no error-code condition, and a redirect with no
    HostName must not be given one.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")
    rules = [
        {"Condition": {"KeyPrefixEquals": "docs/"},
         "Redirect": {"ReplaceKeyPrefixWith": "documents/"}},
        {"Condition": {"HttpErrorCodeReturnedEquals": "404"},
         "Redirect": {"HostName": "example.com", "Protocol": "https", "HttpRedirectCode": "302",
                      "ReplaceKeyWith": "not-found.html"}},
        {"Redirect": {"ReplaceKeyPrefixWith": "fallback/"}},
    ]
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "IndexDocument": {"Suffix": "index.html"}, "RoutingRules": rules})

    got = _website(s3, bucket)
    stored = got.get("RoutingRules") or []
    assert len(stored) == 3, f"three routing rules were written; {len(stored)} read back: {stored!r}"
    assert stored == rules, (
        f"the routing rules must read back in declared order with every nested member as written and "
        f"none added; wrote {rules!r}, read {stored!r}"
    )
    assert got.get("IndexDocument") == {"Suffix": "index.html"}, (
        f"the index suffix must survive beside the rules; got {got.get('IndexDocument')!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
