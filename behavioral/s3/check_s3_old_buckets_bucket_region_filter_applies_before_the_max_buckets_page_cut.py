"""s3-old-buckets-bucket-region-filter-applies-before-the-max-buckets-page-cut."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-old-buckets-bucket-region-filter-applies-before-the-max-buckets-page-cut"
GROUP = "list-buckets-pagination"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBuckets with BucketRegion and MaxBuckets=1 pages only that region's buckets: a bucket of another region between them costs no page.

    Counting a region's buckets page by page is correct only if the region filter is applied before each page is cut.
    """
    region = _regional(ctx)
    tok = ctx.unique_name("sim2real-scn-oldb-rp-")
    first = _new_bucket(ctx, f"{tok}-a", region)
    between = _new_bucket(ctx, f"{tok}-b", "us-east-1")
    last = _new_bucket(ctx, f"{tok}-c", region)
    s3 = ctx.client("s3", region=region)

    # Control: unfiltered, the foreign-region bucket sits between the two in name order.
    names = _poll(lambda: [b["Name"] for b in s3.list_buckets(Prefix=tok)["Buckets"]],
                  lambda n: n == [first, between, last], timeout_s=60.0,
                  description=f"the three buckets list under {tok!r}")
    assert names == [first, between, last], f"unfiltered listing under the prefix: {names!r}"

    pages: list[list[str]] = []
    tokens: list[object] = []
    params = {"Prefix": tok, "BucketRegion": region, "MaxBuckets": 1}
    while len(pages) < 5:
        resp = s3.list_buckets(**params)
        pages.append([b["Name"] for b in resp.get("Buckets") or []])
        tokens.append(resp.get("ContinuationToken"))
        if not resp.get("ContinuationToken"):
            break
        params["ContinuationToken"] = resp["ContinuationToken"]

    assert pages == [[first], [last]], (
        f"BucketRegion={region!r} with MaxBuckets=1 must give exactly the pages {[[first], [last]]!r}, "
        f"never an empty page for the us-east-1 bucket between them; got {pages!r}"
    )
    assert bool(tokens[0]) and tokens[-1] is None, (
        f"the first page must carry a ContinuationToken and the last none; got {[bool(t) for t in tokens]!r}"
    )


def _regional(ctx) -> str:
    """A region whose S3 endpoint is not us-east-1: ctx.region, or us-west-2 when that is us-east-1."""
    return ctx.region if ctx.region != "us-east-1" else "us-west-2"


def _new_bucket(ctx, name: str, region: str) -> str:
    """Create a tagged bucket homed in `region` and register its teardown at once."""
    s3 = ctx.client("s3", region=region)
    params = {"Bucket": name}
    # us-east-1 is named because CreateBucket refuses a LocationConstraint there.
    if region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
