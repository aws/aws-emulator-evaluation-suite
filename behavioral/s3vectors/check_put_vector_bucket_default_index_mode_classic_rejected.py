"""put-vector-bucket-default-index-mode-classic-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-vector-bucket-default-index-mode-classic-rejected"
GROUP = "index-mode"
SERVICES = ["s3vectors"]

_BUCKET_ARN = re.compile(
    r"^arn:aws[-a-z0-9]*:s3vectors:[a-z0-9-]+:[0-9]{12}:bucket/[a-z0-9][a-z0-9-.]{1,61}[a-z0-9]$"
)
_NO_CLASSIC = (
    "defaultIndexMode cannot be set to CLASSIC because this vector bucket does not support "
    "CLASSIC mode"
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; any error but the listed not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` pair ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _default_mode(s3v, bucket_arn: str):
    return s3v.get_vector_bucket(vectorBucketArn=bucket_arn)["vectorBucket"].get("defaultIndexMode")


def _tagged_keys(ctx, s3v, bucket: str, index: str, want: list[str]) -> list[str]:
    """Keys a topK=1 ``$startsWith`` query returns, re-read until equal to ``want`` or late."""
    deadline = time.monotonic() + max(15.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        keys = [v["key"] for v in s3v.query_vectors(
            vectorBucketName=bucket, indexName=index, topK=1,
            queryVector={"float32": [0.0, 1.0]},
            filter={"label": {"$startsWith": "team-b/"}},
        )["vectors"]]
        if keys == want or time.monotonic() > deadline:
            return keys
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A newly created vector bucket refuses CLASSIC as its default index mode and keeps
    ENHANCED, which it accepts; an index created afterwards inherits ENHANCED and pre-filters.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_PutVectorBucketDefaultIndexMode.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-indexes.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-behav-dim-").lower()
    index = "inherits-default"

    bucket_arn = s3v.create_vector_bucket(
        vectorBucketName=bucket, tags={"sim2real": CHECK})["vectorBucketArn"]
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket),
                             "NotFoundException"))
    assert _BUCKET_ARN.match(bucket_arn) and bucket_arn.endswith(f":bucket/{bucket}"), (
        f"CreateVectorBucket returned vectorBucketArn of unexpected shape: {bucket_arn!r}"
    )

    initial = _default_mode(s3v, bucket_arn)
    assert initial == "ENHANCED", f"a new vector bucket reported defaultIndexMode {initial!r}"

    # The legal neighbour succeeds first, so the refusal below is about CLASSIC alone.
    s3v.put_vector_bucket_default_index_mode(vectorBucketArn=bucket_arn, defaultIndexMode="ENHANCED")
    assert _default_mode(s3v, bucket_arn) == "ENHANCED", "setting ENHANCED moved the default"

    got = _refusal(lambda: s3v.put_vector_bucket_default_index_mode(
        vectorBucketName=bucket, defaultIndexMode="CLASSIC"))
    assert got == ("ValidationException", _NO_CLASSIC), (
        f"PutVectorBucketDefaultIndexMode CLASSIC on a new bucket answered {got!r}, "
        f"expected ('ValidationException', {_NO_CLASSIC!r})"
    )
    after = _default_mode(s3v, bucket_arn)
    assert after == "ENHANCED", f"after the refused change the default read {after!r}"

    s3v.create_index(
        vectorBucketName=bucket, indexName=index, dataType="float32", dimension=2,
        distanceMetric="euclidean", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=bucket, indexName=index), "NotFoundException"))
    mode = s3v.get_index(vectorBucketName=bucket, indexName=index)["index"].get("indexMode")
    assert mode == "ENHANCED", f"an index created after the refusal reported indexMode {mode!r}"

    s3v.put_vectors(
        vectorBucketName=bucket, indexName=index,
        vectors=[
            {"key": "closest", "data": {"float32": [0.0, 1.0]}, "metadata": {"label": "team-a/x"}},
            {"key": "distant", "data": {"float32": [8.0, -8.0]}, "metadata": {"label": "team-b/y"}},
        ],
    )
    keys = _tagged_keys(ctx, s3v, bucket, index, ["distant"])
    assert keys == ["distant"], (
        f"a topK=1 query filtered on label $startsWith 'team-b/' returned {keys!r}, expected "
        "['distant']: the filter applies before the search even when the match is not nearest"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
