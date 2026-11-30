"""s3v-vbi-delete-vector-bucket-holding-indexes-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3v-vbi-delete-vector-bucket-holding-indexes-rejected"
GROUP = "vector-bucket-indexes-rejected"
SERVICES = ["s3vectors"]

#: ListVectors / QueryVectors have been read-after-write consistent in every measured run, but no
#: AWS document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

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

MSG_BUCKET_NOT_EMPTY = "The specified vector bucket is not empty"
MSG_BUCKET_NOT_FOUND = "The specified vector bucket could not be found"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVectorBucket is refused ConflictException while ANY index remains, whether or not that
    index holds vectors; only deleting every index in the bucket lifts the refusal.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    bucket = est["bucket"]

    code, msg = _error(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket))
    assert code == "ConflictException", f"a bucket holding two indexes must be refused; got {code!r}"
    assert msg == MSG_BUCKET_NOT_EMPTY, f"unexpected {code!r} message {msg!r}"
    names = sorted(i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket)["indexes"])
    assert names == ["idx-empty", "idx-seeded"], f"both indexes must survive; listed {names!r}"

    # Delete the index holding vectors; the remaining EMPTY index alone still blocks the bucket.
    s3v.delete_index(vectorBucketName=bucket, indexName="idx-seeded")
    code2, msg2 = _error(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket))
    assert code2 == "ConflictException", (
        f"an index with no vectors must still block deletion the same as a seeded one; got {code2!r}"
    )
    assert msg2 == MSG_BUCKET_NOT_EMPTY, f"unexpected {code2!r} message {msg2!r}"
    names2 = sorted(i["indexName"] for i in s3v.list_indexes(vectorBucketName=bucket)["indexes"])
    assert names2 == ["idx-empty"], f"only the empty index should remain; listed {names2!r}"

    # Delete the last index; the bucket now deletes.
    s3v.delete_index(vectorBucketName=bucket, indexName="idx-empty")
    _poll(lambda: s3v.list_indexes(vectorBucketName=bucket)["indexes"], lambda xs: xs == [],
          description="the deleted indexes stop being listed")
    s3v.delete_vector_bucket(vectorBucketName=bucket)
    gone_code, gone_msg = _error(lambda: s3v.get_vector_bucket(vectorBucketName=bucket))
    assert gone_code == "NotFoundException", (
        f"once its indexes are gone the bucket deletes; GetVectorBucket must then refuse "
        f"NotFoundException, got {gone_code!r}"
    )
    assert gone_msg == MSG_BUCKET_NOT_FOUND, f"unexpected {gone_code!r} message {gone_msg!r}"


def _new_bucket(ctx, s3v, prefix: str, **kwargs) -> str:
    """A fresh vector bucket under ctx.unique_name; its cleanup is registered before anything lands."""
    bucket = ctx.unique_name(prefix)
    s3v.create_vector_bucket(vectorBucketName=bucket, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3v, bucket))
    return bucket


def _drop_bucket(s3v, bucket: str) -> None:
    """Delete every live index (vectors go with it), then the bucket; a failed delete raises.

    The check's own body may already have deleted the bucket by the time this runs, so a
    NotFoundException from either step means there is nothing left to clean up, not a failure.
    """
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
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _new_index(s3v, bucket: str, name: str, tags: dict, *, dimension: int = _DIM,
               metric: str = "cosine") -> str:
    """Create a tagged float32 index in `bucket` (the bucket's cleanup deletes it); return its ARN."""
    resp = s3v.create_index(
        vectorBucketName=bucket,
        indexName=name,
        dataType="float32",
        dimension=dimension,
        distanceMetric=metric,
        tags=tags,
    )
    return resp["indexArn"]


def _estate(ctx, s3v, prefix: str) -> dict:
    """An AES256 vector bucket holding two indexes: one seeded with vectors, one empty."""
    tags = {"sim2real:managed": "true", "sim2real:prefix": prefix.rstrip("-")}
    bucket = _new_bucket(ctx, s3v, prefix, encryptionConfiguration={"sseType": "AES256"}, tags=tags)
    seeded = _new_index(s3v, bucket, "idx-seeded", tags)
    empty = _new_index(s3v, bucket, "idx-empty", tags)
    s3v.put_vectors(indexArn=seeded, vectors=[dict(v) for v in _SEED])
    return {"bucket": bucket, "seeded": seeded, "empty": empty}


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
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
