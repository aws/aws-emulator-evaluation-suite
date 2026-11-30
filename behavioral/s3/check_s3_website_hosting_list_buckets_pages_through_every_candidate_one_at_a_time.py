"""s3-website-hosting-list-buckets-pages-through-every-candidate-one-at-a-time."""

from __future__ import annotations

import time

from behavioral_harness import tags


CHECK = "s3-website-hosting-list-buckets-pages-through-every-candidate-one-at-a-time"
GROUP = "website-config-source-selection"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBuckets with Prefix and MaxBuckets=1 pages through every candidate once, one per page, in
    name order, with no token after the last. The two boundary candidates — reached before any
    continuation, and only once the token drops — round back their exact website document.
    """
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-scn-webp-")
    names = [f"{base}-{suffix}" for suffix in ("a", "b", "c", "d")]
    for name in names:
        kwargs = {"Bucket": name}
        # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
        if ctx.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**kwargs)
        ctx.on_cleanup(lambda n=name: _empty_and_delete_bucket(ctx, n))
        s3.put_bucket_tagging(
            Bucket=name,
            Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"},
                                 {"Key": "sim2real:check", "Value": CHECK}]},
        )
    first_doc = {"IndexDocument": {"Suffix": "index.html"}}
    last_doc = {"RedirectAllRequestsTo": {"HostName": "example.com"}}
    s3.put_bucket_website(Bucket=names[0], WebsiteConfiguration=first_doc)
    s3.put_bucket_website(Bucket=names[-1], WebsiteConfiguration=last_doc)

    _poll(lambda: _bucket_names_with_prefix(s3, base + "-"), lambda got: len(got) >= len(names),
          timeout_s=60.0, description="ListBuckets shows every candidate bucket")

    pages: list[list[str]] = []
    kwargs = {"Prefix": base + "-", "MaxBuckets": 1}
    while True:
        resp = s3.list_buckets(**kwargs)
        pages.append([b["Name"] for b in resp.get("Buckets") or []])
        token = resp.get("ContinuationToken")
        if not token:
            break
        assert len(pages) <= len(names) + 2, f"pagination did not terminate after {len(pages)} pages: {pages!r}"
        kwargs["ContinuationToken"] = token
    nonempty = [p for p in pages if p]
    assert all(len(p) == 1 for p in nonempty), f"MaxBuckets=1 must cap every page at one bucket; pages {pages!r}"
    walked = [n for p in pages for n in p]
    assert walked == names, (
        f"the token walk must visit every candidate exactly once in name order, {names!r}; it visited "
        f"{walked!r} over pages {pages!r}"
    )
    websites = {name: _website_or_none(s3, name) for name in walked}
    assert websites == {names[0]: first_doc, names[1]: None, names[2]: None, names[-1]: last_doc}, (
        f"the first candidate (reached before any continuation) and the last (reached only once the "
        f"token drops) must round-trip the exact document each was given, and the two in between "
        f"stay unconfigured; the walk derived {websites!r}"
    )


# ===== helpers (self-contained) =====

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


def _website_or_none(s3, bucket: str) -> dict | None:
    """The bucket's GetBucketWebsite document minus ResponseMetadata, or None.

    NoSuchWebsiteConfiguration is the ONLY code that means "not hosting"; any other error is a
    failure of the walk, not an answer, so it is re-raised rather than folded into "no".
    """
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_website(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchWebsiteConfiguration":
            return None
        raise
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
