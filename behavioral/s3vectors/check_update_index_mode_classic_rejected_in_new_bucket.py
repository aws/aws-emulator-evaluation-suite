"""update-index-mode-classic-rejected-in-new-bucket."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-index-mode-classic-rejected-in-new-bucket"
GROUP = "index-mode"
SERVICES = ["s3vectors"]

_DIM = 4
_REFUSAL = (
    "indexMode cannot be set to CLASSIC because the vector bucket does not support CLASSIC mode"
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _mode(s3v, bucket: str, index: str) -> str | None:
    return s3v.get_index(vectorBucketName=bucket, indexName=index)["index"].get("indexMode")


def _filtered_keys(s3v, bucket: str, index: str, colour: str) -> list[str]:
    """Keys QueryVectors returns for a probe near ``near-a`` filtered to one colour."""
    deadline = time.monotonic() + 60
    while True:
        hits = s3v.query_vectors(
            vectorBucketName=bucket,
            indexName=index,
            topK=1,
            queryVector={"float32": [1.0, 0.0, 0.0, 0.0]},
            filter={"colour": {"$eq": colour}},
        )["vectors"]
        if hits or time.monotonic() > deadline:
            return [h["key"] for h in hits]
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An index in a newly created vector bucket refuses a switch to CLASSIC mode, keeps its
    ENHANCED mode, accepts ENHANCED, and still answers metadata-filtered queries.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_UpdateIndexMode.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-mode-vb-").lower()
    index = "mode-probe-idx"

    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket),
                             "NotFoundException"))
    s3v.create_index(
        vectorBucketName=bucket,
        indexName=index,
        dataType="float32",
        dimension=_DIM,
        distanceMetric="cosine",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=bucket, indexName=index), "NotFoundException"))

    before = _mode(s3v, bucket, index)
    assert before == "ENHANCED", f"a new bucket's index reported indexMode {before!r}, not ENHANCED"

    # The legal neighbour: ENHANCED may be set on any index.
    s3v.update_index_mode(vectorBucketName=bucket, indexName=index, indexMode="ENHANCED")
    assert _mode(s3v, bucket, index) == "ENHANCED", "setting ENHANCED changed the index mode"

    got = _refusal(lambda: s3v.update_index_mode(
        vectorBucketName=bucket, indexName=index, indexMode="CLASSIC"))
    assert got == ("ValidationException", _REFUSAL), (
        f"UpdateIndexMode CLASSIC on an index of a new bucket answered {got!r}, "
        f"expected ('ValidationException', {_REFUSAL!r})"
    )

    after = _mode(s3v, bucket, index)
    assert after == "ENHANCED", f"after the refused switch GetIndex reported indexMode {after!r}"

    s3v.put_vectors(
        vectorBucketName=bucket,
        indexName=index,
        vectors=[
            {"key": "near-a", "data": {"float32": [1.0, 0.0, 0.0, 0.0]},
             "metadata": {"colour": "red"}},
            {"key": "far-b", "data": {"float32": [0.0, 0.0, 0.0, 1.0]},
             "metadata": {"colour": "blue"}},
        ],
    )
    blue = _filtered_keys(s3v, bucket, index, "blue")
    assert blue == ["far-b"], (
        f"a topK=1 query filtered to colour=blue returned {blue!r}, expected ['far-b']: the "
        "filter must hold even when the only match is not the nearest vector"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
