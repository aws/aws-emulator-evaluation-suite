"""s3-website-hosting-derivation-selects-exactly-the-website-configured-buckets."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags


CHECK = "s3-website-hosting-derivation-selects-exactly-the-website-configured-buckets"
GROUP = "website-config-source-selection"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listing buckets then probing GetBucketWebsite selects exactly the buckets hosting a website.

    The set covers an index site, a redirect-all site, a never-configured and a deleted website.
    """
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-scn-webd-")
    names = {role: f"{base}-{role}" for role in ("index", "redirect", "plain", "deleted")}
    for name in names.values():
        kwargs = {"Bucket": name}
        # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))

    s3.put_bucket_website(Bucket=names["index"],
                          WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    s3.put_bucket_website(Bucket=names["redirect"],
                          WebsiteConfiguration={"RedirectAllRequestsTo": {"HostName": "example.com"}})
    s3.put_bucket_website(Bucket=names["deleted"],
                          WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    s3.delete_bucket_website(Bucket=names["deleted"])

    candidates = _poll(lambda: sorted(_bucket_names_with_prefix(s3, base + "-")),
                       lambda got: len(got) >= 4, timeout_s=60.0,
                       description="ListBuckets shows all four candidate buckets")
    assert candidates == sorted(names.values()), (
        f"ListBuckets narrowed to {base + '-'!r} must enumerate exactly the four buckets; got {candidates!r}"
    )
    hosting = _derive_website_buckets(s3, candidates)
    assert hosting == sorted([names["index"], names["redirect"]]), (
        f"exactly the index website and the redirect-all website host a website; the derivation "
        f"selected {hosting!r} out of {candidates!r}"
    )

    index_body = _website(s3, names["index"])
    assert set(index_body) == {"IndexDocument"}, (
        f"the index site's GetBucketWebsite body must carry only IndexDocument; got keys {sorted(index_body)!r}"
    )
    redirect_body = _website(s3, names["redirect"])
    assert set(redirect_body) == {"RedirectAllRequestsTo"}, (
        f"the redirect-all site's GetBucketWebsite body must carry only RedirectAllRequestsTo; "
        f"got keys {sorted(redirect_body)!r}"
    )


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _bucket_names_with_prefix(s3, prefix: str, page_size: int | None = None) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken; in listing order.

    The account may hold other buckets, so the walk is narrowed by Prefix and still paginated:
    a Prefix narrows a page without bounding it.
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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _derive_website_buckets(s3, candidates: list[str]) -> list[str]:
    """The task's derivation: a bucket hosts a website iff GetBucketWebsite answers with a document.

    NoSuchWebsiteConfiguration is the ONLY code that means "not hosting"; any other error is a
    failure of the walk, not an answer, so it is re-raised rather than folded into "no".
    """
    from botocore.exceptions import ClientError

    hosting: list[str] = []
    for bucket in candidates:
        try:
            s3.get_bucket_website(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchWebsiteConfiguration":
                continue
            raise
        hosting.append(bucket)
    return sorted(hosting)


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise on any failure but NoSuchBucket."""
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
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
