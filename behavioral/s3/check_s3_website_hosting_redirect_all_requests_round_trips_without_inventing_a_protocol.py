"""s3-website-hosting-redirect-all-requests-round-trips-without-inventing-a-protocol."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-website-hosting-redirect-all-requests-round-trips-without-inventing-a-protocol"
GROUP = "website-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A redirect-all website reads back with only its host name: no defaulted Protocol, no index.

    A declared Protocol then round-trips beside a new host name.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")
    s3.put_bucket_website(Bucket=bucket,
                          WebsiteConfiguration={"RedirectAllRequestsTo": {"HostName": "example.com"}})

    got = _website(s3, bucket)
    assert got == {"RedirectAllRequestsTo": {"HostName": "example.com"}}, (
        f"a redirect-all document with no Protocol must read back with only HostName set and no other "
        f"member; got {got!r}"
    )

    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "RedirectAllRequestsTo": {"HostName": "example.org", "Protocol": "https"}})
    got2 = _website(s3, bucket)
    assert got2 == {"RedirectAllRequestsTo": {"HostName": "example.org", "Protocol": "https"}}, (
        f"a declared Protocol must round-trip beside the new host; got {got2!r}"
    )


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in ctx.region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "project", "Value": "sim2real"}]})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Raises on any failure but NoSuchBucket.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
