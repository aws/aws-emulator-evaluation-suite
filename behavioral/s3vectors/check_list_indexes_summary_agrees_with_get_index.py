"""list-indexes-summary-agrees-with-get-index."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-indexes-summary-agrees-with-get-index"
GROUP = "index-listing"
SERVICES = ["s3vectors"]

_SUMMARY_FIELDS = ("vectorBucketName", "indexName", "indexArn", "creationTime")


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


def _listed(s3v, bucket: str) -> dict:
    """Every index summary in ``bucket``, keyed by index name, following each page token."""
    found, token = {}, None
    while True:
        kwargs = {"vectorBucketName": bucket, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = s3v.list_indexes(**kwargs)
        for item in page["indexes"]:
            found[item["indexName"]] = item
        token = page.get("nextToken")
        if not token:
            return found


def _wait_listed(ctx, s3v, bucket: str, names: set) -> dict:
    """Poll the listing until it holds exactly ``names``; raise when the wait runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        found = _listed(s3v, bucket)
        if set(found) == names:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"ListIndexes holds {sorted(found)!r}, expected {sorted(names)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListIndexes summary carries the same bucket name, index name, ARN and creation time
    that GetIndex returns for that index, whether GetIndex is addressed by name or by the listed ARN.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_S3VectorBuckets_ListIndexes.html
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-behav-s3v-lsg-").lower()
    s3v.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3v.delete_vector_bucket(vectorBucketName=b),
                             "NotFoundException"))

    shapes = {
        ctx.unique_name("sim2real-lsg-cos-").lower(): (4, "cosine"),
        ctx.unique_name("sim2real-lsg-euc-").lower(): (8, "euclidean"),
    }
    for name, (dimension, metric) in shapes.items():
        s3v.create_index(vectorBucketName=bucket, indexName=name, dataType="float32",
                         dimension=dimension, distanceMetric=metric)
        ctx.on_cleanup(_teardown(
            lambda b=bucket, n=name: s3v.delete_index(vectorBucketName=b, indexName=n),
            "NotFoundException"))

    listed = _wait_listed(ctx, s3v, bucket, set(shapes))

    for name, (dimension, metric) in shapes.items():
        summary = listed[name]
        by_name = s3v.get_index(vectorBucketName=bucket, indexName=name)["index"]
        by_arn = s3v.get_index(indexArn=summary["indexArn"])["index"]
        for field in _SUMMARY_FIELDS:
            assert summary[field] == by_name[field], (
                f"index {name!r}: ListIndexes {field}={summary[field]!r}, "
                f"GetIndex by name {field}={by_name[field]!r}"
            )
            assert by_arn[field] == by_name[field], (
                f"index {name!r}: GetIndex by the listed ARN {field}={by_arn[field]!r}, "
                f"by name {field}={by_name[field]!r}"
            )
        assert (by_arn["dimension"], by_arn["distanceMetric"]) == (dimension, metric), (
            f"index {name!r}: GetIndex by the listed ARN returned dimension "
            f"{by_arn['dimension']!r} and metric {by_arn['distanceMetric']!r}, "
            f"expected {dimension!r} and {metric!r}"
        )

    arns = {listed[n]["indexArn"] for n in shapes}
    assert len(arns) == len(shapes), f"the two indexes listed {len(arns)} distinct ARNs"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
