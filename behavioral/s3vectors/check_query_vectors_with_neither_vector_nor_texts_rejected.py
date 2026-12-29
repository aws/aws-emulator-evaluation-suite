"""query-vectors-with-neither-vector-nor-texts-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-vectors-with-neither-vector-nor-texts-rejected"
GROUP = "vector-query"
SERVICES = ["s3vectors"]

_DOCS = {
    "doc-lamp": ([1.0, 0.0, 0.0], "lighthouse keeper logbook"),
    "doc-tide": ([0.0, 1.0, 0.0], "harbour tide tables"),
    "doc-trail": ([0.0, 0.0, 1.0], "mountain trail map"),
}
_NEITHER_MSG = "Query must provide a queryVector, queryTexts, or both"


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means already deleted, any other refusal raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _until(ctx, read, ok, what: str):
    """Re-run ``read`` until ``ok`` holds on its answer; raise with the last answer otherwise."""
    deadline = time.monotonic() + min(300.0, max(5.0, (ctx.time_left() or 900.0) - 60))
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {last!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """QueryVectors runs with queryVector, queryTexts or both, and is refused with
    ValidationException when a request carries neither.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-querying-full-text-and-vector-search.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-qneither-").lower()
    index = "text-and-vector"

    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b)))
    s3v.create_index(
        vectorBucketName=bucket, indexName=index, dataType="float32", dimension=3,
        distanceMetric="euclidean", tags={"sim2real": CHECK},
        metadataConfiguration={"textSearchConfigurations": [{"metadataKey": "body"}]},
    )
    ctx.on_cleanup(_gone_ok(
        lambda b=bucket, i=index: s3v.delete_index(vectorBucketName=b, indexName=i)))

    # A searchable key serves full-text queries once its status reads ACTIVE.
    _until(
        ctx,
        lambda: s3v.get_index(vectorBucketName=bucket, indexName=index)["index"]
        .get("metadataConfiguration", {}).get("textSearchConfigurations", []),
        lambda cfgs: [(c["metadataKey"], c.get("status")) for c in cfgs] == [("body", "ACTIVE")],
        "the body key's text search configuration reaching ACTIVE",
    )

    s3v.put_vectors(
        vectorBucketName=bucket, indexName=index,
        vectors=[{"key": k, "data": {"float32": v}, "metadata": {"body": t}}
                 for k, (v, t) in _DOCS.items()],
    )
    target = {"vectorBucketName": bucket, "indexName": index, "topK": 3}
    texts = [{"text": "lighthouse", "metadataKey": "body"}]

    by_text = _until(
        ctx,
        lambda: [v["key"] for v in s3v.query_vectors(**target, queryTexts=texts)["vectors"]],
        lambda keys: bool(keys),
        "a full-text-only query returning a match",
    )
    assert by_text[0] == "doc-lamp", f"full-text query for 'lighthouse' ranked {by_text!r}"
    assert "doc-trail" not in by_text, f"a document without the term matched: {by_text!r}"

    by_vector = _until(
        ctx,
        lambda: [v["key"] for v in s3v.query_vectors(
            **target, queryVector={"float32": [0.0, 1.0, 0.0]})["vectors"]],
        lambda keys: set(keys) == set(_DOCS),
        "a vector-only query returning all three documents",
    )
    assert by_vector[0] == "doc-tide", f"vector-only query ranked {by_vector!r}"

    got = _refusal(lambda: s3v.query_vectors(**target))
    assert got == ("ValidationException", _NEITHER_MSG), (
        f"a query with neither queryVector nor queryTexts gave {got!r}, "
        f"expected ('ValidationException', {_NEITHER_MSG!r})"
    )

    hybrid = [v["key"] for v in s3v.query_vectors(
        **target, queryTexts=texts, queryVector={"float32": [1.0, 0.0, 0.0]})["vectors"]]
    assert hybrid and hybrid[0] == "doc-lamp", f"hybrid query ranked {hybrid!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
