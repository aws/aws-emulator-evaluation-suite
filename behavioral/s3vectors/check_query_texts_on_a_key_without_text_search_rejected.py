"""query-texts-on-a-key-without-text-search-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-texts-on-a-key-without-text-search-rejected"
GROUP = "vector-query"
SERVICES = ["s3vectors"]

_ROWS = {
    "note-a": ([0.2, 0.9], "copper kettle", "kitchen inventory"),
    "note-b": ([0.9, 0.2], "garden hose", "outdoor inventory"),
}
_UNSEARCHABLE_MSG = "One or more metadataKeys in queryTexts are not configured for text search on this index"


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
    deadline = time.monotonic() + min(600.0, max(5.0, (ctx.time_left() or 900.0) - 60))
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {last!r}")
        time.sleep(2.0)


def _statuses(s3v, bucket: str, index: str) -> dict:
    cfgs = (s3v.get_index(vectorBucketName=bucket, indexName=index)["index"]
            .get("metadataConfiguration", {}).get("textSearchConfigurations", []))
    return {c["metadataKey"]: c.get("status") for c in cfgs}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A full-text query on a metadata key with no text search configuration is refused, and the
    same query matches once UpdateMetadataConfiguration makes that key searchable.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-configuring-full-text-search.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-qtkey-").lower()
    index = "partly-searchable"

    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b)))
    s3v.create_index(
        vectorBucketName=bucket, indexName=index, dataType="float32", dimension=2,
        distanceMetric="cosine", tags={"sim2real": CHECK},
        metadataConfiguration={"textSearchConfigurations": [{"metadataKey": "title"}]},
    )
    ctx.on_cleanup(_gone_ok(
        lambda b=bucket, i=index: s3v.delete_index(vectorBucketName=b, indexName=i)))
    _until(ctx, lambda: _statuses(s3v, bucket, index), lambda s: s == {"title": "ACTIVE"},
           "the title key reaching ACTIVE")

    s3v.put_vectors(
        vectorBucketName=bucket, indexName=index,
        vectors=[{"key": k, "data": {"float32": v}, "metadata": {"title": t, "shelf": s}}
                 for k, (v, t, s) in _ROWS.items()],
    )
    target = {"vectorBucketName": bucket, "indexName": index, "topK": 2}

    on_title = _until(
        ctx,
        lambda: [v["key"] for v in s3v.query_vectors(
            **target, queryTexts=[{"text": "kettle", "metadataKey": "title"}])["vectors"]],
        lambda keys: bool(keys),
        "a full-text query on the searchable title key returning a match",
    )
    assert on_title == ["note-a"], f"'kettle' on title matched {on_title!r}, expected ['note-a']"

    shelf_query = [{"text": "outdoor", "metadataKey": "shelf"}]
    got = _refusal(lambda: s3v.query_vectors(**target, queryTexts=shelf_query))
    assert got == ("ValidationException", _UNSEARCHABLE_MSG), (
        f"a full-text query on the unconfigured shelf key gave {got!r}, "
        f"expected ('ValidationException', {_UNSEARCHABLE_MSG!r})"
    )
    assert _statuses(s3v, bucket, index) == {"title": "ACTIVE"}, "the refused query changed the index"

    s3v.update_metadata_configuration(
        vectorBucketName=bucket, indexName=index,
        add={"textSearchConfigurations": [{"metadataKey": "shelf"}]},
    )
    _until(ctx, lambda: _statuses(s3v, bucket, index),
           lambda s: s == {"title": "ACTIVE", "shelf": "ACTIVE"}, "the shelf key reaching ACTIVE")

    on_shelf = _until(
        ctx,
        lambda: [v["key"] for v in s3v.query_vectors(**target, queryTexts=shelf_query)["vectors"]],
        lambda keys: bool(keys),
        "the same shelf query returning a match after the key became searchable",
    )
    assert on_shelf == ["note-b"], f"'outdoor' on shelf matched {on_shelf!r}, expected ['note-b']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
