"""s3v-vbi-reseeding-the-index-is-idempotent."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-reseeding-the-index-is-idempotent"
GROUP = "vector-bucket-indexes"
SERVICES = ["s3vectors"]

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Three 123-dimension float32 vectors, each a constant fill, with two metadata keys. Only the
#: first index is seeded; the second stays empty.
_DIM = 123
_SEED = (
    {
        "key": "doc-001",
        "data": {"float32": [0.1] * 123},
        "metadata": {"category": "science", "title": "Quantum Computing Basics"},
    },
    {
        "key": "doc-002",
        "data": {"float32": [0.2] * 123},
        "metadata": {"category": "engineering", "title": "Bridge Design Patterns"},
    },
    {
        "key": "doc-003",
        "data": {"float32": [0.3] * 123},
        "metadata": {"category": "science", "title": "Neural Network Architectures"},
    },
)
_SEED_KEYS = sorted(v["key"] for v in _SEED)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-running the same PutVectors batch leaves the index at three vectors, not six, and untouched.

    PutVectors upserts by key, so replaying the same seed must converge to the same state instead
    of duplicating it, and must leave the sibling index empty.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    first = _poll(
        lambda: _list_all(s3v, indexArn=est["seeded"], returnMetadata=True),
        lambda vs: len(vs) >= len(_SEED),
        description="the first seeding is listed",
    )
    s3v.put_vectors(indexArn=est["seeded"], vectors=[dict(v) for v in _SEED])
    second = _list_all(s3v, indexArn=est["seeded"], returnMetadata=True)
    key = lambda v: v["key"]  # noqa: E731
    assert len(second) == len(_SEED), (
        f"re-seeding must not add vectors: {len(_SEED)} expected, listed {len(second)}: "
        f"{[v['key'] for v in second]!r}"
    )
    assert sorted(second, key=key) == sorted(first, key=key), (
        f"re-seeding must converge to the same state; first {first!r}, second {second!r}"
    )
    assert _list_all(s3v, indexArn=est["empty"]) == [], "re-seeding must not touch the sibling index"


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh vector bucket under ctx.unique_name; its cleanup is registered before anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(vectorBucketName=bucket, **kwargs)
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


def _new_index(s3v, bucket: str, name: str, *, dimension: int = _DIM, metric: str = "cosine",
               **kwargs) -> str:
    """Create a float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
        **kwargs,
    )
    return resp["indexArn"]


def _estate(ctx, s3v, prefix: str) -> dict:
    """An AES256 bucket holding a seeded index and an empty sibling index."""
    managed_tags = {"sim2real:managed": "true", "sim2real:prefix": prefix}
    bucket = _new_bucket(ctx, s3v, prefix, encryptionConfiguration={"sseType": "AES256"},
                         tags=managed_tags)
    seeded = _new_index(s3v, bucket, "idx-seeded", tags=managed_tags)
    empty = _new_index(s3v, bucket, "idx-empty", tags=managed_tags)
    s3v.put_vectors(indexArn=seeded, vectors=[dict(v) for v in _SEED])
    return {"bucket": bucket, "seeded": seeded, "empty": empty}


def _list_all(s3v, **kwargs) -> list[dict]:
    """Every vector ListVectors returns for the given addressing, following nextToken."""
    out: list[dict] = []
    token = None
    while True:
        kw = dict(kwargs)
        if token:
            kw["nextToken"] = token
        page = s3v.list_vectors(**kw)
        out += page.get("vectors") or []
        token = page.get("nextToken")
        if not token:
            return out


def _poll(probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=2.0,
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
