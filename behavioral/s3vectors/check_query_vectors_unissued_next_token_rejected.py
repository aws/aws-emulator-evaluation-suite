"""query-vectors-unissued-next-token-rejected."""

from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-vectors-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["s3vectors"]

_GONE = ("NotFoundException",)
# One past the documented 100 results per QueryVectors page, so the full ranking needs a token.
_POPULATION = 101
_PAGE_CAP = 100
_PROBE = {"float32": [0.0, 0.0]}
_MADE_UP = base64.b64encode(b"page-two-of-a-query-never-run").decode()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """QueryVectors refuses a nextToken it never issued, while the token its own first page
    returned still yields the one remaining nearest neighbour.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-limitations.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-s3v-qtok-")
    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket), *_GONE))
    index = "ranked-idx"
    s3v.create_index(
        vectorBucketName=bucket,
        indexName=index,
        dataType="float32",
        dimension=2,
        distanceMetric="euclidean",
    )
    ctx.on_cleanup(
        _teardown(lambda: s3v.delete_index(vectorBucketName=bucket, indexName=index), *_GONE)
    )
    # Vector n sits n+1 away from the probe, so the ranking is total and has no ties.
    ranked = [f"pt-{n:03d}" for n in range(_POPULATION)]
    s3v.put_vectors(
        vectorBucketName=bucket,
        indexName=index,
        vectors=[{"key": k, "data": {"float32": [float(n + 1), 0.0]}} for n, k in enumerate(ranked)],
    )

    def query(**extra):
        return s3v.query_vectors(
            vectorBucketName=bucket,
            indexName=index,
            topK=_POPULATION,
            queryVector=_PROBE,
            returnDistance=True,
            **extra,
        )

    # A fresh write becomes searchable without a documented bound, so the first page is polled.
    deadline = time.monotonic() + 60
    first = query()
    while len(first["vectors"]) < _PAGE_CAP and time.monotonic() < deadline:
        time.sleep(2)
        first = query()
    first_keys = [v["key"] for v in first["vectors"]]
    token = first.get("nextToken")
    assert first_keys == ranked[:_PAGE_CAP] and token, (
        f"first page held {len(first_keys)} keys starting {first_keys[:3]!r} with token "
        f"present={bool(token)}; expected the {_PAGE_CAP} nearest in order and a token"
    )

    got = _refusal(lambda: query(nextToken=_MADE_UP))
    assert got == ("ValidationException", "Invalid page token"), (
        f"a nextToken QueryVectors never issued gave {got!r}, expected "
        "('ValidationException', 'Invalid page token')"
    )

    second = query(nextToken=token)
    second_keys = [v["key"] for v in second["vectors"]]
    assert second_keys == ranked[_PAGE_CAP:], (
        f"the issued token after the refusal returned {second_keys!r}, expected {ranked[_PAGE_CAP:]!r}"
    )
    assert not second.get("nextToken"), (
        f"the last page still carried a nextToken of {len(second['nextToken'])} characters"
    )
    distances = [v["distance"] for v in first["vectors"] + second["vectors"]]
    assert distances == sorted(distances), (
        f"distances across the two pages are not non-decreasing: {distances[-4:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
