"""s3v-vbi-list-indexes-orders-names-lexicographically-and-filters-by-prefix."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-list-indexes-orders-names-lexicographically-and-filters-by-prefix"
GROUP = "vector-bucket-indexes"
SERVICES = ["s3vectors"]

_DIM = 123

#: No AWS document bounds ListIndexes' propagation delay after CreateIndex, so wait for all three
#: to land before grading their order; a target that lists them at once pays nothing extra.
_PROPAGATION_DEADLINE_S = 30.0


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListIndexes returns a bucket's indexes in byte order of name, and prefix narrows the set.

    Names differing only in a numeric suffix (n-10 < n-100 < n-9 lexicographically) are where
    numeric and lexicographic order disagree; prefix n-1 and maxResults=1 paging must agree with it.
    """
    s3v = ctx.client("s3vectors")
    bucket = _new_bucket(ctx, s3v, "sim2real-scn-vbi-")
    created = {"n-9", "n-100", "n-10"}
    for name in created:
        _new_index(s3v, bucket, name)

    names = _poll_until(
        lambda: [i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket)["indexes"]],
        lambda ns: set(ns) == created,
        description="all three created indexes appear in ListIndexes",
    )
    assert names == ["n-10", "n-100", "n-9"], (
        f"ListIndexes must return names in lexicographic order; got {names!r}"
    )
    pref = [i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket, prefix="n-1")["indexes"]]
    assert pref == ["n-10", "n-100"], f"prefix n-1 must select n-10 and n-100; got {pref!r}"

    paged, token = [], None
    for _ in range(5):
        kw = {"vectorBucketName": bucket, "maxResults": 1}
        if token:
            kw["nextToken"] = token
        resp = s3v.list_indexes(**kw)
        paged += [i["indexName"] for i in resp["indexes"]]
        token = resp.get("nextToken")
        if not token:
            break
    assert paged == names, f"paging with maxResults=1 must yield {names!r} in order; got {paged!r}"


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh, tagged vector bucket under ctx.unique_name; its cleanup is registered before
    anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(
        vectorBucketName=bucket,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-scn-vbi"},
        **kwargs,
    )
    ctx.on_cleanup(lambda: _drop_bucket(s3v, bucket))
    return bucket


def _drop_bucket(s3v, bucket: str) -> None:
    """Delete every index (vectors go with it), then the bucket; a failed delete raises."""
    from botocore.exceptions import ClientError

    try:
        token = None
        while True:
            kw = {"vectorBucketName": bucket}
            if token:
                kw["nextToken"] = token
            page = s3v.list_indexes(**kw)
            for idx in page.get("indexes") or []:
                s3v.delete_index(vectorBucketName=bucket, indexName=idx["indexName"])
            token = page.get("nextToken")
            if not token:
                break
        s3v.delete_vector_bucket(vectorBucketName=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise


def _poll_until(probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=1.0,
                description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _new_index(s3v, bucket: str, name: str, *, dimension: int = _DIM, metric: str = "cosine") -> str:
    """Create a tagged float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-scn-vbi"},
    )
    return resp["indexArn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
