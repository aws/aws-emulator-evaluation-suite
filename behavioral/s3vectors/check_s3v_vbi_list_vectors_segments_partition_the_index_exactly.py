"""s3v-vbi-list-vectors-segments-partition-the-index-exactly."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-list-vectors-segments-partition-the-index-exactly"
GROUP = "vector-bucket-indexes"
SERVICES = ["s3vectors"]

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Three 123-dimension float32 vectors, each a constant fill, with two metadata keys. Only the
#: FIRST index is seeded; the second stays empty.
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
    """Parallel ListVectors segments partition each index exactly: disjoint, and together the whole.

    For 2 and 3 segments, each key of the seeded index lands in exactly one segment, and every
    segment of the empty sibling index comes back empty rather than inventing or borrowing keys.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    _poll(
        lambda: _list_all(s3v, indexArn=est["seeded"]),
        lambda vs: len(vs) >= len(_SEED),
        description="the seeded index lists its vectors",
    )
    for count in (2, 3):
        segments = [
            sorted(v["key"] for v in _list_all(
                s3v, indexArn=est["seeded"], segmentCount=count, segmentIndex=i))
            for i in range(count)
        ]
        flat = [k for seg in segments for k in seg]
        assert len(flat) == len(set(flat)), (
            f"segmentCount={count}: no key may appear in two segments; segments {segments!r}"
        )
        assert sorted(flat) == _SEED_KEYS, (
            f"segmentCount={count}: the segments together must be exactly {_SEED_KEYS!r}; "
            f"segments {segments!r}"
        )

        empty_segments = [
            _list_all(s3v, indexArn=est["empty"], segmentCount=count, segmentIndex=i)
            for i in range(count)
        ]
        assert all(seg == [] for seg in empty_segments), (
            f"segmentCount={count}: every segment of the empty sibling index must be empty; "
            f"got {empty_segments!r}"
        )


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh, tagged vector bucket under ctx.unique_name; cleanup is registered before anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(
        vectorBucketName=bucket,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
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
                try:
                    s3v.delete_index(vectorBucketName=bucket, indexName=idx["indexName"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NotFoundException":
                        raise
            token = page.get("nextToken")
            if not token:
                break
        s3v.delete_vector_bucket(vectorBucketName=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _new_index(s3v, bucket: str, name: str, *, dimension: int = _DIM, metric: str = "cosine") -> str:
    """Create a tagged float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
    )
    return resp["indexArn"]


def _estate(ctx, s3v, prefix: str) -> dict:
    """An AES256 vector bucket holding a seeded index and an empty sibling index."""
    bucket = _new_bucket(ctx, s3v, prefix, encryptionConfiguration={"sseType": "AES256"})
    seeded = _new_index(s3v, bucket, "idx-seeded")
    empty = _new_index(s3v, bucket, "idx-empty")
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
