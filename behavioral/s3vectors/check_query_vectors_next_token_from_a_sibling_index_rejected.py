"""query-vectors-next-token-from-a-sibling-index-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-vectors-next-token-from-a-sibling-index-rejected"
GROUP = "pagination"
SERVICES = ["s3vectors"]

_GONE = ("NotFoundException",)
# QueryVectors returns at most 100 results per page; one more forces a second page.
_DEEP = 101
_SHALLOW = 4
_PROBE = {"float32": [0.0, 1.0]}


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


def _seed(ctx, s3v, bucket: str, index: str, prefix: str, count: int) -> list[str]:
    """Create ``index`` holding ``count`` vectors at strictly increasing distance from the probe."""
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
    keys = [f"{prefix}-{n:03d}" for n in range(count)]
    s3v.put_vectors(
        vectorBucketName=bucket,
        indexName=index,
        vectors=[{"key": k, "data": {"float32": [0.0, float(n + 2)]}} for n, k in enumerate(keys)],
    )
    return keys


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A QueryVectors nextToken is bound to the index that issued it: the sibling index refuses
    it, the issuer still honours it, and the sibling answers its own untokened query in full.
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-s3v-qsib-")
    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket), *_GONE))
    deep = _seed(ctx, s3v, bucket, "deep-idx", "deep", _DEEP)
    shallow = _seed(ctx, s3v, bucket, "shallow-idx", "shallow", _SHALLOW)

    def query(index: str, **extra):
        return s3v.query_vectors(
            vectorBucketName=bucket, indexName=index, topK=_DEEP, queryVector=_PROBE, **extra
        )

    # Fresh writes become searchable without a documented bound, so the first page is polled.
    deadline = time.monotonic() + 60
    first = query("deep-idx")
    while not first.get("nextToken") and time.monotonic() < deadline:
        time.sleep(2)
        first = query("deep-idx")
    token = first.get("nextToken")
    first_keys = [v["key"] for v in first["vectors"]]
    assert token and first_keys == deep[:100], (
        f"the deep index's first page held {len(first_keys)} keys, token present={bool(token)}; "
        "expected its 100 nearest in order and a token"
    )

    got = _refusal(lambda: query("shallow-idx", nextToken=token))
    assert got == ("ValidationException", "Invalid page token"), (
        f"the deep index's token on the shallow index gave {got!r}, expected "
        "('ValidationException', 'Invalid page token')"
    )

    own = query("shallow-idx")
    own_keys = [v["key"] for v in own["vectors"]]
    assert own_keys == shallow and not own.get("nextToken"), (
        f"the shallow index's own query returned {own_keys!r} (token present="
        f"{bool(own.get('nextToken'))}), expected {shallow!r} on one page"
    )

    resumed = query("deep-idx", nextToken=token)
    resumed_keys = [v["key"] for v in resumed["vectors"]]
    assert resumed_keys == deep[100:] and not resumed.get("nextToken"), (
        f"the issuer's token after the refusal returned {resumed_keys!r}, expected {deep[100:]!r} "
        "and no further token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
