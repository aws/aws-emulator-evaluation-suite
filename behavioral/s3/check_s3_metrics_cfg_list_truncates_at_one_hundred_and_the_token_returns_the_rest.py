"""s3-metrics-cfg-list-truncates-at-one-hundred-and-the-token-returns-the-rest."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-list-truncates-at-one-hundred-and-the-token-returns-the-rest"
GROUP = "metrics-config-representation"
SERVICES = ["s3"]

#: One past the page size. ListBucketMetricsConfigurations takes no MaxResults, so the boundary is
#: only reachable by writing 101 configurations.
_N = 101
_PAGE = 100


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The metrics list pages at 100 by Id order, not write order, and ContinuationToken returns
    exactly the lexicographically-remaining configurations, once, with IsTruncated flipping once."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    want = [f"cfg{i:04d}" for i in range(_N)]
    for cfg_id in reversed(want):
        s3.put_bucket_metrics_configuration(
            Bucket=bucket, Id=cfg_id, MetricsConfiguration={"Id": cfg_id})

    page1 = s3.list_bucket_metrics_configurations(Bucket=bucket)
    ids1 = [c["Id"] for c in page1.get("MetricsConfigurationList") or []]
    assert ids1 == sorted(want)[:_PAGE], (
        f"written last-to-first, the first page must still be the {_PAGE} lexicographically "
        f"smallest ids, not the last {_PAGE} written; it held {ids1!r}"
    )
    assert page1.get("IsTruncated") is True, (
        f"the first page must report IsTruncated=True; it reported {page1.get('IsTruncated')!r}"
    )
    token = page1.get("NextContinuationToken")
    assert isinstance(token, str) and token, (
        f"a truncated page must carry a NextContinuationToken; got {token!r}"
    )
    assert "ContinuationToken" not in page1, (
        f"an unpaginated FIRST request must not echo a ContinuationToken it was never sent; the "
        f"response carried {page1.get('ContinuationToken')!r}"
    )

    page2 = s3.list_bucket_metrics_configurations(Bucket=bucket, ContinuationToken=token)
    ids2 = [c["Id"] for c in page2.get("MetricsConfigurationList") or []]
    assert ids2 == sorted(want)[_PAGE:], (
        f"the second page must hold exactly the remaining lexicographically-largest "
        f"{_N - _PAGE} ids, in order; it held {ids2!r}"
    )
    assert page2.get("IsTruncated") is False, (
        f"the last page must report IsTruncated=False; it reported {page2.get('IsTruncated')!r}"
    )
    assert page2.get("ContinuationToken") == token, (
        f"the second page must echo the token it was sent; it echoed "
        f"{page2.get('ContinuationToken')!r} for a request carrying {token!r}"
    )
    assert "NextContinuationToken" not in page2, (
        f"a final page must not offer another token; it offered "
        f"{page2.get('NextContinuationToken')!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    The metrics configurations need no teardown of their own: they are sub-resources of the bucket and
    go with it.
    """
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
