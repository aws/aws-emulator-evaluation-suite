"""delete-vectors-over-500-keys-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-vectors-over-500-keys-rejected"
GROUP = "vector-deletion"
SERVICES = ["s3vectors"]

_LIMIT = 500
_STORED = ("doc-0", "doc-1", "doc-2")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _present(s3v, bucket: str, index: str) -> set:
    got = s3v.get_vectors(vectorBucketName=bucket, indexName=index, keys=list(_STORED))
    return {v["key"] for v in got["vectors"]}


def _wait_present(ctx, s3v, bucket: str, index: str, want: set) -> set:
    """Poll GetVectors until the stored keys present are exactly ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        seen = _present(s3v, bucket, index)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"GetVectors found {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


def _keys(count: int) -> list:
    """The stored keys followed by never-written keys, ``count`` in all."""
    return list(_STORED) + [f"unwritten-{i:04d}" for i in range(count - len(_STORED))]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteVectors refuses 501 keys in one request and deletes none of them, while 500 keys,
    the documented maximum, are accepted and remove the stored vectors among them.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_DeleteVectors.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-behav-s3v-dvk-").lower()
    index = ctx.unique_name("sim2real-dvk-idx-").lower()
    s3v.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b),
                             "NotFoundException"))
    s3v.create_index(vectorBucketName=bucket, indexName=index, dataType="float32", dimension=3,
                     distanceMetric="euclidean")
    ctx.on_cleanup(_teardown(
        lambda b=bucket, i=index: s3v.delete_index(vectorBucketName=b, indexName=i),
        "NotFoundException"))

    s3v.put_vectors(vectorBucketName=bucket, indexName=index, vectors=[
        {"key": k, "data": {"float32": [float(n), 1.0, 0.5]}} for n, k in enumerate(_STORED)
    ])
    _wait_present(ctx, s3v, bucket, index, set(_STORED))

    code, message = _refusal(lambda: s3v.delete_vectors(
        vectorBucketName=bucket, indexName=index, keys=_keys(_LIMIT + 1)))
    assert code == "ValidationException", f"501 keys were refused with {code!r}: {message!r}"
    expected = (
        "1 validation error detected. Value with length 501 at '/keys' failed to satisfy "
        "constraint: Member must have length between 1 and 500, inclusive"
    )
    assert message == expected, f"501 keys were refused with message {message!r}"
    after_refusal = _present(s3v, bucket, index)
    assert after_refusal == set(_STORED), (
        f"after the refused request GetVectors found {sorted(after_refusal)!r}, "
        f"expected every stored key {sorted(_STORED)!r}"
    )

    s3v.delete_vectors(vectorBucketName=bucket, indexName=index, keys=_keys(_LIMIT))
    _wait_present(ctx, s3v, bucket, index, set())


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
