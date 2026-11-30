"""s3v-vbi-put-vectors-with-the-wrong-dimension-rejected."""

from __future__ import annotations

import struct
import time

from behavioral_harness import tags

CHECK = "s3v-vbi-put-vectors-with-the-wrong-dimension-rejected"
GROUP = "vector-bucket-indexes-rejected"
SERVICES = ["s3vectors"]

#: ListVectors / GetVectors have been read-after-write consistent in every measured run, but no AWS
#: document bounds it, so each read of freshly written state polls to its condition.
_PROPAGATION_DEADLINE_S = 120.0

#: Three 123-dimension float32 vectors, each a constant fill, with two metadata keys. Only the FIRST
#: index is seeded; the second stays empty.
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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch PutVectors request fails atomically: one wrong-dimension vector among several refuses
    the whole request, not just itself. The refused batch leaves an existing key's data untouched and
    its well-formed new vectors unstored; the same batch at full dimension stores all three.
    """
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    _poll(lambda: _list_all(s3v, indexArn=est["seeded"]), lambda vs: len(vs) >= len(_SEED),
          description="the seeded index lists its vectors")

    overwrite = {"key": "doc-001", "data": {"float32": [0.9] * _DIM}}
    fresh = {"key": "doc-new", "data": {"float32": [0.4] * _DIM}}
    short_bad = {"key": "doc-short", "data": {"float32": [0.1] * (_DIM - 1)}}

    got = _error(lambda: s3v.put_vectors(indexArn=est["seeded"], vectors=[overwrite, short_bad, fresh]))
    assert got == (
        "ValidationException",
        f"Invalid record for key '{short_bad['key']}': vector must have length {_DIM}, but has "
        f"length {_DIM - 1}",
    ), (
        f"a batch with one {_DIM - 1}-value vector among well-formed ones must be refused with the "
        f"exact message; got {got!r}"
    )

    present = _get(s3v, est["seeded"], ["doc-001", "doc-new", "doc-short"])
    assert present.get("doc-001") == [_as_float32(0.1)] * _DIM, (
        f"the refused batch must leave doc-001's existing data untouched; got {present.get('doc-001')!r}"
    )
    assert "doc-new" not in present and "doc-short" not in present, (
        f"the refused batch must store none of its other vectors either; got keys {sorted(present)!r}"
    )

    short_ok = {"key": "doc-short", "data": {"float32": [0.1] * _DIM}}
    s3v.put_vectors(indexArn=est["seeded"], vectors=[overwrite, short_ok, fresh])
    present = _poll(
        lambda: _get(s3v, est["seeded"], ["doc-001", "doc-new", "doc-short"]),
        lambda g: set(g) == {"doc-001", "doc-new", "doc-short"}
        and g["doc-001"] == [_as_float32(0.9)] * _DIM,
        description="the full-dimension control batch is stored",
    )
    assert present["doc-001"] == [_as_float32(0.9)] * _DIM, (
        f"the control batch's overwrite of doc-001 must land; got {present['doc-001']!r}"
    )
    assert present["doc-new"] == [_as_float32(0.4)] * _DIM, (
        f"the control batch's new vector must land; got {present['doc-new']!r}"
    )
    assert present["doc-short"] == [_as_float32(0.1)] * _DIM, (
        f"the control batch's corrected vector must land; got {present['doc-short']!r}"
    )


# ===== self-contained plumbing =====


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
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3vec"},
    )
    return resp["indexArn"]


def _estate(ctx, s3v, prefix: str) -> dict:
    """A tagged AES256 bucket holding a seeded index and an empty sibling index."""
    bucket = _new_bucket(
        ctx, s3v, prefix,
        encryptionConfiguration={"sseType": "AES256"},
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3vec"},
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


def _get(s3v, index_arn: str, keys: list[str]) -> dict[str, list[float]]:
    """GetVectors' float32 data for every key found among `keys`; a missing key is simply absent."""
    resp = s3v.get_vectors(indexArn=index_arn, keys=keys, returnData=True)
    return {v["key"]: [_as_float32(x) for x in v["data"]["float32"]] for v in resp["vectors"]}


def _as_float32(value: float) -> float:
    """`value` rounded to its float32 representation, matching what the API stores and returns."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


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
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
