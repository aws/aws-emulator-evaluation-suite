"""s3v-vbi-seeded-index-holds-three-vectors-and-the-sibling-index-is-empty."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-seeded-index-holds-three-vectors-and-the-sibling-index-is-empty"
GROUP = "vector-bucket-indexes"
SERVICES = ["s3vectors"]

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Seeded content: three 123-dimension float32 vectors, each a constant fill, with two metadata
#: keys. Only the FIRST index is seeded; the second stays empty.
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
    """Of two indexes in one bucket, ListVectors finds the three seeded vectors, with the exact
    metadata each was written with, in one index and none in the other.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")

    seeded = _poll(
        lambda: _list_all(s3v, indexArn=est["seeded"], returnMetadata=True),
        lambda vs: len(vs) >= len(_SEED),
        description="the seeded index lists its vectors",
    )
    assert sorted(v["key"] for v in seeded) == _SEED_KEYS, (
        f"the seeded index must list exactly {_SEED_KEYS!r}; it listed {[v['key'] for v in seeded]!r}"
    )
    by_key = {v["key"]: v.get("metadata") for v in seeded}
    want = {v["key"]: v["metadata"] for v in _SEED}
    assert by_key == want, f"each vector must carry the metadata it was written with; got {by_key!r}"
    categories = {m["category"] for m in by_key.values()}
    assert categories == {"science", "engineering"}, (
        f"the distinct categories across the seeded index must be science and engineering; got "
        f"{sorted(categories)!r}"
    )

    empty = _list_all(s3v, indexArn=est["empty"], returnMetadata=True)
    assert empty == [], f"the unseeded sibling index must list no vectors; it listed {empty!r}"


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


def _new_index(s3v, bucket: str, name: str, *, dimension: int = _DIM, metric: str = "cosine") -> str:
    """Create a tagged float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
        tags={"sim2real:managed": "true"},
    )
    return resp["indexArn"]


def _estate(ctx, s3v, prefix: str) -> dict:
    """An AES256 vector bucket holding a seeded index and an empty sibling index."""
    bucket = _new_bucket(
        ctx, s3v, prefix,
        encryptionConfiguration={"sseType": "AES256"},
        tags={"sim2real:managed": "true", "sim2real:prefix": prefix},
    )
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
