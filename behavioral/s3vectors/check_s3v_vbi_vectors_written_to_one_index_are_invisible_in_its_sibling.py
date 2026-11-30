"""s3v-vbi-vectors-written-to-one-index-are-invisible-in-its-sibling."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-vectors-written-to-one-index-are-invisible-in-its-sibling"
GROUP = "vector-bucket-indexes"
SERVICES = ["s3vectors"]

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Seeded content: three 123-dimension float32 vectors, each a
#: constant fill, with two metadata keys. Only the FIRST index is seeded; the second stays empty.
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
    """Vectors put into one index are absent from its sibling by key, by listing and by query.

    Checked through all three read paths at once, since a store keying vectors by bucket rather
    than by index would leak across siblings through some of them but not others.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    probe = {"float32": [0.5] * _DIM}

    # Positive control: every read path finds the vectors where they were written.
    hits = _poll(
        lambda: s3v.query_vectors(indexArn=est["seeded"], topK=3, queryVector=probe)
        .get("vectors") or [],
        lambda vs: len(vs) >= len(_SEED),
        description="the seeded index answers a query with its vectors",
    )
    assert sorted(v["key"] for v in hits) == _SEED_KEYS, f"seeded query returned {hits!r}"
    seeded_get = s3v.get_vectors(indexArn=est["seeded"], keys=_SEED_KEYS).get("vectors") or []
    assert sorted(v["key"] for v in seeded_get) == _SEED_KEYS, f"seeded get returned {seeded_get!r}"

    by_key = s3v.get_vectors(indexArn=est["empty"], keys=_SEED_KEYS).get("vectors") or []
    assert by_key == [], f"GetVectors on the sibling must find none of the seeded keys; got {by_key!r}"
    listed = _list_all(s3v, indexArn=est["empty"])
    assert listed == [], f"ListVectors on the sibling must be empty; got {listed!r}"
    near = s3v.query_vectors(indexArn=est["empty"], topK=3, queryVector=probe)
    assert near.get("vectors") == [], (
        f"QueryVectors on the sibling must return no neighbours; got {near.get('vectors')!r}"
    )
    assert near.get("distanceMetric") == "cosine", (
        f"an empty index still answers with its declared metric; got {near.get('distanceMetric')!r}"
    )


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh vector bucket under ctx.unique_name; its cleanup is registered before anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(vectorBucketName=bucket, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3v, bucket))
    return bucket


def _drop_bucket(s3v, bucket: str) -> None:
    """Delete every index (vectors go with it), then the bucket."""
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
    """Create a float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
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
    """Builds the estate: an AES256 bucket, a seeded index and an empty sibling index."""
    bucket = _new_bucket(
        ctx,
        s3v,
        prefix,
        encryptionConfiguration={"sseType": "AES256"},
        tags={"sim2real:managed": "true", "sim2real:prefix": prefix.rstrip("-")},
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
