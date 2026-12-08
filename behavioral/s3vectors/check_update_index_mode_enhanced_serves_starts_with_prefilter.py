"""update-index-mode-enhanced-serves-starts-with-prefilter."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-index-mode-enhanced-serves-starts-with-prefilter"
GROUP = "index-mode"
SERVICES = ["s3vectors"]

_INDEX_ARN = re.compile(
    r"^arn:aws[-a-z0-9]*:s3vectors:[a-z0-9-]+:[0-9]{12}:bucket/"
    r"[a-z0-9][a-z0-9-.]{1,61}[a-z0-9]/index/[a-z0-9][a-z0-9-.]{1,61}[a-z0-9]$"
)
_GONE = "The specified index could not be found"

# Points exact in float32; the one nearest the probe carries a path outside the wanted prefix.
_DOCS = {
    "near-other": ([1.0, 0.0, 0.0], "reports/2026/q1"),
    "mid-wanted": ([0.75, 0.5, 0.0], "manuals/eu/setup"),
    "far-wanted": ([0.0, 0.0, 1.0], "manuals/eu/repair"),
    "far-sibling": ([0.0, 1.0, 0.0], "manuals/us/setup"),
}
_PROBE = [1.0, 0.0, 0.0]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``, treating only the listed codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` raised by ``fn``; a call that succeeds raises with its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _prefix_hits(ctx, s3v, index_arn: str, prefix: str, top_k: int, want: list[str]) -> list[str]:
    """Keys a ``$startsWith`` query returns, re-read until they equal ``want`` or time runs short."""
    deadline = time.monotonic() + max(15.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        found = s3v.query_vectors(
            indexArn=index_arn,
            topK=top_k,
            queryVector={"float32": _PROBE},
            filter={"path": {"$startsWith": prefix}},
        )["vectors"]
        keys = [v["key"] for v in found]
        if keys == want or time.monotonic() > deadline:
            return keys
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """UpdateIndexMode accepts ENHANCED by index ARN on an index already ENHANCED: the index keeps
    its vectors and pre-filters `$startsWith` queries, and the bucket default and a sibling index
    read the same before and after. A deleted index is no longer found by the call.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_UpdateIndexMode.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-index-mode.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-behav-uim-").lower()
    target = "prefix-target"
    sibling = "prefix-sibling"

    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket),
                             "NotFoundException"))

    created = s3v.create_index(
        vectorBucketName=bucket, indexName=target, dataType="float32", dimension=3,
        distanceMetric="cosine", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=bucket, indexName=target), "NotFoundException"))
    index_arn = created["indexArn"]
    assert _INDEX_ARN.match(index_arn) and index_arn.endswith(f":bucket/{bucket}/index/{target}"), (
        f"CreateIndex returned indexArn of unexpected shape: {index_arn!r}"
    )

    s3v.create_index(
        vectorBucketName=bucket, indexName=sibling, dataType="float32", dimension=3,
        distanceMetric="euclidean", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=bucket, indexName=sibling), "NotFoundException"))

    s3v.put_vectors(
        indexArn=index_arn,
        vectors=[{"key": k, "data": {"float32": v}, "metadata": {"path": p}}
                 for k, (v, p) in _DOCS.items()],
    )

    before = s3v.get_index(vectorBucketName=bucket, indexName=target)["index"]
    assert before["indexMode"] == "ENHANCED", (
        f"GetIndex before the update reported indexMode {before.get('indexMode')!r}"
    )
    sibling_before = s3v.get_index(vectorBucketName=bucket, indexName=sibling)["index"]
    default_before = s3v.get_vector_bucket(
        vectorBucketName=bucket)["vectorBucket"].get("defaultIndexMode")
    assert default_before == "ENHANCED", (
        f"the bucket default index mode read {default_before!r} before the update"
    )

    answer = s3v.update_index_mode(indexArn=index_arn, indexMode="ENHANCED")
    extra = sorted(k for k in answer if k != "ResponseMetadata")
    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200 and extra == [], (
        f"UpdateIndexMode answered status {answer['ResponseMetadata']['HTTPStatusCode']!r} "
        f"with members {extra!r}, expected 200 and an empty body"
    )

    index = s3v.get_index(vectorBucketName=bucket, indexName=target)["index"]
    assert (index["indexMode"], index["dimension"], index["distanceMetric"]) == (
        "ENHANCED", 3, "cosine"), (
        f"GetIndex after the update reported mode/dimension/metric "
        f"{(index.get('indexMode'), index.get('dimension'), index.get('distanceMetric'))!r}"
    )
    other = s3v.get_index(vectorBucketName=bucket, indexName=sibling)["index"]
    pair = (other.get("indexMode"), other.get("distanceMetric"))
    assert pair == (sibling_before["indexMode"], sibling_before["distanceMetric"]) == (
        "ENHANCED", "euclidean"), (
        f"the sibling index reported mode/metric {pair!r} after the update, "
        f"{(sibling_before.get('indexMode'), sibling_before.get('distanceMetric'))!r} before"
    )
    default = s3v.get_vector_bucket(vectorBucketName=bucket)["vectorBucket"].get("defaultIndexMode")
    assert default == default_before, (
        f"the bucket default index mode read {default!r} after the update, {default_before!r} before"
    )

    stored = s3v.get_vectors(
        indexArn=index_arn, keys=list(_DOCS), returnData=True, returnMetadata=True)["vectors"]
    seen = {v["key"]: (v["data"]["float32"], v["metadata"]["path"]) for v in stored}
    assert seen == _DOCS, f"GetVectors after the update returned {seen!r}, expected {_DOCS!r}"

    # The nearest vector does not match the prefix, so only pre-filtering returns the wanted keys.
    wanted = _prefix_hits(ctx, s3v, index_arn, "manuals/eu/", 10, ["mid-wanted", "far-wanted"])
    assert wanted == ["mid-wanted", "far-wanted"], (
        f"a topK=10 query filtered on path $startsWith 'manuals/eu/' returned {wanted!r}, "
        "expected ['mid-wanted', 'far-wanted'] nearest first"
    )
    single = _prefix_hits(ctx, s3v, index_arn, "manuals/", 1, ["mid-wanted"])
    assert single == ["mid-wanted"], (
        f"a topK=1 query filtered on path $startsWith 'manuals/' returned {single!r}, "
        "expected the nearest matching key ['mid-wanted']"
    )

    s3v.delete_index(indexArn=index_arn)
    got = _refusal(lambda: s3v.update_index_mode(indexArn=index_arn, indexMode="ENHANCED"))
    assert got == ("NotFoundException", _GONE), (
        f"UpdateIndexMode on the deleted index answered {got!r}, "
        f"expected ('NotFoundException', {_GONE!r})"
    )
    names = {i["indexName"] for p in s3v.get_paginator("list_indexes").paginate(
        vectorBucketName=bucket) for i in p["indexes"]}
    assert names == {sibling}, f"ListIndexes after the delete returned {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
