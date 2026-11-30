"""s3v-vbi-cli-upstream-query-counts-three-and-zero."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3v-vbi-cli-upstream-query-counts-three-and-zero"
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
    """The AWS CLI's `list-vectors --query` answers 3 for the seeded index and 0 for the empty one.

    Grades the CLI's own request serialisation, pagination and client-side JMESPath filtering, a
    different code path from this suite's SDK checks on the same seeded/empty split.
    """
    require_tools("aws")
    s3v = ctx.client("s3vectors")
    est = _estate(ctx, s3v, "sim2real-scn-vbi-")
    _poll(lambda: _list_all(s3v, indexArn=est["seeded"]), lambda vs: len(vs) >= len(_SEED),
          description="the seeded index lists its vectors")

    def cli(arn: str, query: str) -> str:
        proc = subprocess.run(
            ["aws", "s3vectors", "list-vectors", "--region", ctx.region, "--index-arn", arn,
             "--return-metadata", "--query", query, "--output", "json"],
            capture_output=True, text=True, timeout=120, env=ctx.subprocess_env(),
        )
        assert proc.returncode == 0, (
            f"the CLI read must succeed; rc={proc.returncode} stderr={proc.stderr[-400:]!r}"
        )
        return proc.stdout

    first = json.loads(cli(est["seeded"], "length(vectors)"))
    assert first == len(_SEED), f"length(vectors) on the seeded index must be 3; got {first!r}"
    cats = json.loads(cli(est["seeded"], "vectors[].metadata.category"))
    assert sorted(set(cats)) == ["engineering", "science"] and len(cats) == len(_SEED), (
        f"the categories query must return one category per vector, science and engineering; "
        f"got {cats!r}"
    )
    second = json.loads(cli(est["empty"], "length(vectors)"))
    assert second == 0, f"length(vectors) on the empty index must be 0; got {second!r}"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
