"""s3v-vbi-create-index-reusing-a-name-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-create-index-reusing-a-name-rejected"
GROUP = "vector-bucket-indexes-rejected"
SERVICES = ["s3vectors"]

MSG_CONFLICT = "An index with the specified name already exists"

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Three 123-dimension float32 vectors, each a constant fill, with two metadata keys. Only the
#: seeded index below holds any of them; its sibling stays empty.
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateIndex reusing an index name in the bucket is refused ConflictException, whatever its
    config, and the refusal disturbs neither the original's declared configuration nor the vectors
    already written into it; a fresh name in the same bucket still succeeds.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    bucket = est["bucket"]

    code, msg = _error(lambda: s3v.create_index(vectorBucketName=bucket, indexName="idx-seeded",
                                                 dataType="float32", dimension=8,
                                                 distanceMetric="euclidean"))
    assert code == "ConflictException", f"reusing an index name must be refused ConflictException; got {code!r}"
    assert msg == MSG_CONFLICT, f"unexpected {code!r} message {msg!r}"

    idx = s3v.get_index(vectorBucketName=bucket, indexName="idx-seeded")["index"]
    assert (idx["dimension"], idx["distanceMetric"]) == (_DIM, "cosine"), (
        f"the refused re-create must leave the original {_DIM}/cosine; got "
        f"{idx['dimension']!r}/{idx['distanceMetric']!r}"
    )

    names = sorted(i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket)["indexes"])
    assert names == ["idx-empty", "idx-seeded"], f"no index may be added by the refusal; got {names!r}"

    vecs = _poll(
        lambda: _list_all(s3v, indexArn=est["seeded"]),
        lambda vs: sorted(v["key"] for v in vs) == _SEED_KEYS,
        description="idx-seeded still holding all three seeded vectors after the refused re-create",
    )
    got_keys = sorted(v["key"] for v in vecs)
    assert got_keys == _SEED_KEYS, f"the refusal must not disturb the seeded vectors; got {got_keys!r}"

    empty_vecs = _list_all(s3v, indexArn=est["empty"])
    assert empty_vecs == [], f"the refusal must not write into the sibling index; got {empty_vecs!r}"

    other = ctx.unique_name("idx-ok-")
    s3v.create_index(vectorBucketName=bucket, indexName=other, dataType="float32",
                      dimension=8, distanceMetric="cosine", tags={"sim2real:managed": "true"})
    ctx.on_cleanup(lambda: s3v.delete_index(vectorBucketName=bucket, indexName=other))
    got_other = s3v.get_index(vectorBucketName=bucket, indexName=other)["index"]["indexName"]
    assert got_other == other, f"a sibling index with a distinct name must still succeed; got {got_other!r}"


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
    """An AES256 bucket holding a seeded index and an empty sibling index, both tagged."""
    bucket = _new_bucket(ctx, s3v, prefix, encryptionConfiguration={"sseType": "AES256"},
                          tags={"sim2real:managed": "true"})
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


def _error(fn) -> tuple[str, str]:
    """Call fn(); return its botocore (code, message). An unexpected SUCCESS raises."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
