"""s3-analytics-export-config-reads-back-each-member-and-a-reput-replaces-it."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-analytics-export-config-reads-back-each-member-and-a-reput-replaces-it"
GROUP = "analytics"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) survived DeleteObjects: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params: dict = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketAnalyticsConfiguration returns every member a full PutBucketAnalyticsConfiguration
    set, and a second put under the same Id replaces the whole document rather than merging it.
    """
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    source = _bucket(ctx, s3, "sim2real-sca-src-")
    export = _bucket(ctx, s3, "sim2real-sca-dst-")
    export_arn = f"arn:{partition}:s3:::{export}"

    # The export bucket admits S3's analytics delivery from the source bucket only.
    s3.put_bucket_policy(Bucket=export, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AnalyticsExportFromSource",
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"{export_arn}/analysis/*",
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:s3:::{source}"},
                "StringEquals": {"aws:SourceAccount": ctx.account, "s3:x-amz-acl": "bucket-owner-full-control"},
            },
        }],
    }))

    config_id = "ledger-cold-tiering"
    first = {
        "Id": config_id,
        "Filter": {"And": {"Prefix": "reports/", "Tags": [
            {"Key": "team", "Value": "ledger"},
            {"Key": "tier", "Value": "cold"},
        ]}},
        "StorageClassAnalysis": {"DataExport": {
            "OutputSchemaVersion": "V_1",
            "Destination": {"S3BucketDestination": {
                "Format": "CSV",
                "BucketAccountId": ctx.account,
                "Bucket": export_arn,
                "Prefix": "analysis/",
            }},
        }},
    }
    s3.put_bucket_analytics_configuration(Bucket=source, Id=config_id, AnalyticsConfiguration=first)

    got = s3.get_bucket_analytics_configuration(Bucket=source, Id=config_id)["AnalyticsConfiguration"]
    assert got["Id"] == config_id, f"Id read back as {got.get('Id')!r}"
    conj = got["Filter"]["And"]
    assert conj["Prefix"] == "reports/", f"Filter.And.Prefix read back as {conj!r}"
    tag_pairs = sorted((t["Key"], t["Value"]) for t in conj["Tags"])
    assert tag_pairs == [("team", "ledger"), ("tier", "cold")], f"Filter.And.Tags read back as {tag_pairs!r}"
    assert set(got["Filter"]) == {"And"}, f"Filter carries members beyond And: {got['Filter']!r}"
    data_export = got["StorageClassAnalysis"]["DataExport"]
    assert data_export["OutputSchemaVersion"] == "V_1", f"OutputSchemaVersion read back as {data_export!r}"
    dest = data_export["Destination"]["S3BucketDestination"]
    assert dest["Format"] == "CSV", f"destination Format read back as {dest!r}"
    assert dest["BucketAccountId"] == ctx.account, "destination BucketAccountId is not the caller's account"
    assert dest["Bucket"] == export_arn, "destination Bucket is not the export bucket's ARN"
    assert dest["Prefix"] == "analysis/", f"destination Prefix read back as {dest.get('Prefix')!r}"

    second = {"Id": config_id, "Filter": {"Prefix": "archive/"}, "StorageClassAnalysis": {}}
    s3.put_bucket_analytics_configuration(Bucket=source, Id=config_id, AnalyticsConfiguration=second)

    replaced = s3.get_bucket_analytics_configuration(Bucket=source, Id=config_id)["AnalyticsConfiguration"]
    assert replaced["Filter"] == {"Prefix": "archive/"}, (
        f"the second put should leave only its prefix filter, got {replaced['Filter']!r}"
    )
    assert "DataExport" not in replaced["StorageClassAnalysis"], (
        f"the export from the first put survived the second: {replaced['StorageClassAnalysis']!r}"
    )

    listed = s3.list_bucket_analytics_configurations(Bucket=source)["AnalyticsConfigurationList"]
    assert [c["Id"] for c in listed] == [config_id], (
        f"the bucket should list one configuration under {config_id!r}, got {[c['Id'] for c in listed]!r}"
    )
    assert listed[0]["Filter"] == {"Prefix": "archive/"}, f"the listed entry kept {listed[0]['Filter']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
