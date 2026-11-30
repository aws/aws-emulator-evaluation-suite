"""s3-analytics-xacct-unconfigured-bucket-omits-the-list-key."""

from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "s3-analytics-xacct-unconfigured-bucket-omits-the-list-key"
GROUP = "analytics-export-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket with no analytics configuration OMITS AnalyticsConfigurationList rather than return it empty.

    Real AWS answers IsTruncated=False with no list member at all, breaking a reader that indexes
    the list without a default; the control is the same bucket carrying the member after one write.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")

    body = {k: v for k, v in s3.list_bucket_analytics_configurations(Bucket=bucket).items()
            if k != "ResponseMetadata"}
    assert body == {"IsTruncated": False}, (
        f"an unconfigured bucket must answer with IsTruncated=False and NO AnalyticsConfigurationList "
        f"member, not an empty one; the body is {body!r}"
    )

    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="One", AnalyticsConfiguration={"Id": "One", "StorageClassAnalysis": {}})
    after = {k: v for k, v in s3.list_bucket_analytics_configurations(Bucket=bucket).items()
             if k != "ResponseMetadata"}
    assert [c.get("Id") for c in after.get("AnalyticsConfigurationList") or []] == ["One"], (
        f"the control: after one write the same call must carry the list member with that one entry; "
        f"the body is {after!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket.

    Analytics configurations are bucket sub-resources and go with the bucket (measured: DeleteBucket
    succeeds with eleven of them attached), so nothing here deletes them one by one.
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
