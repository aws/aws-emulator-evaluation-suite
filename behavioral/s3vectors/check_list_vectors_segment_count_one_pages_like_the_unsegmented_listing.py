"""list-vectors-segment-count-one-pages-like-the-unsegmented-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-vectors-segment-count-one-pages-like-the-unsegmented-listing"
GROUP = "vector-listing"
SERVICES = ["s3vectors"]

_PAGE = 3
_SEEDED = {f"rec-{n:02d}": [float(n), 1.0, 0.5] for n in range(1, 10)}


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means already deleted, any other refusal raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _walk(s3v, bucket: str, index: str, ctx, **extra) -> tuple[list[dict], list[int]]:
    """Every vector ListVectors yields for ``extra`` and each page's size, following nextToken."""
    out: list[dict] = []
    sizes: list[int] = []
    token = None
    while (ctx.time_left() or 900.0) > 30:
        kw = {"vectorBucketName": bucket, "indexName": index, "maxResults": _PAGE, **extra}
        if token:
            kw["nextToken"] = token
        page = s3v.list_vectors(**kw)
        out.extend(page["vectors"])
        sizes.append(len(page["vectors"]))
        token = page.get("nextToken")
        if not token:
            return out, sizes
    raise AssertionError(f"ran out of time paging ListVectors {extra!r}; {len(out)} vectors read")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """segmentCount 1 makes ListVectors sequential: page by page it yields the same keys in the
    same order as a listing without segments, with each vector's metadata intact.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_ListVectors.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-seg1-").lower()
    index = "seq-listing"

    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b)))
    s3v.create_index(
        vectorBucketName=bucket, indexName=index, dataType="float32", dimension=3,
        distanceMetric="euclidean", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(
        lambda b=bucket, i=index: s3v.delete_index(vectorBucketName=b, indexName=i)))

    s3v.put_vectors(
        vectorBucketName=bucket, indexName=index,
        vectors=[{"key": k, "data": {"float32": v}, "metadata": {"ordinal": int(k[-2:])}}
                 for k, v in _SEEDED.items()],
    )

    # Writes become listable shortly after PutVectors returns; wait for all nine.
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 900.0) - 60))
    while True:
        listed, _ = _walk(s3v, bucket, index, ctx)
        plain = [v["key"] for v in listed]
        if set(plain) == set(_SEEDED):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"unsegmented listing never held all nine keys; last {plain!r}")
        time.sleep(1.0)
    assert len(plain) == len(set(plain)), f"unsegmented listing repeated a key: {plain!r}"

    one, sizes = _walk(s3v, bucket, index, ctx, segmentCount=1, segmentIndex=0, returnMetadata=True)
    one_keys = [v["key"] for v in one]
    assert len(sizes) > 1 and max(sizes) <= _PAGE, (
        f"segmentCount=1 with maxResults={_PAGE} over nine keys gave page sizes {sizes!r}; "
        f"expected several pages of at most {_PAGE}"
    )
    assert one_keys == plain, (
        f"segmentCount=1 listing {one_keys!r} differs from the unsegmented order {plain!r}"
    )
    ordinals = {v["key"]: v.get("metadata", {}).get("ordinal") for v in one}
    want = {k: int(k[-2:]) for k in _SEEDED}
    assert ordinals == want, f"metadata through segmentCount=1 was {ordinals!r}, expected {want!r}"

    again = [v["key"] for v in _walk(s3v, bucket, index, ctx, segmentCount=1, segmentIndex=0)[0]]
    assert again == plain, f"a second segmentCount=1 pass gave {again!r}, expected {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
