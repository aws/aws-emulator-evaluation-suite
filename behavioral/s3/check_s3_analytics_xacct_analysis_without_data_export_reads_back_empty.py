"""s3-analytics-xacct-analysis-without-data-export-reads-back-empty."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-analysis-without-data-export-reads-back-empty"
GROUP = "analytics-export-representation"
SERVICES = ["s3"]

#: The foreign account the export declares. A twelve-digit placeholder, built rather than spelled so no account-shaped literal appears in the source.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A storage-class analysis configuration sent without DataExport reads back with an empty
    StorageClassAnalysis, no default export filled in, while a sibling configuration on the same bucket
    keeps the DataExport it was sent."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")

    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="AnalyseOnly",
        AnalyticsConfiguration={"Id": "AnalyseOnly", "StorageClassAnalysis": {}})
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Exporting",
        AnalyticsConfiguration=_export_cfg("Exporting", _dest_arn(ctx, "exp"), account=_FOREIGN))

    by_id = {c["Id"]: c for c in _configs(s3, bucket)}
    assert sorted(by_id) == ["AnalyseOnly", "Exporting"], (
        f"the bucket must list exactly the two configurations written; it lists {sorted(by_id)!r}"
    )
    assert by_id["AnalyseOnly"] == {"Id": "AnalyseOnly", "StorageClassAnalysis": {}}, (
        f"a configuration written with an empty StorageClassAnalysis must read back as exactly that — "
        f"no DataExport skeleton, no Filter; got {by_id['AnalyseOnly']!r}"
    )
    exp = by_id["Exporting"]["StorageClassAnalysis"]
    assert sorted(exp) == ["DataExport"], (
        f"the control: the exporting sibling must keep its DataExport, so the empty one above is a "
        f"preserved shape and not a store that drops the member; got {exp!r}"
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
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _configs(s3, bucket: str) -> list[dict]:
    """Every analytics configuration on the bucket, following NextContinuationToken.

    Hand-rolled because neither boto3 nor the aws CLI defines a paginator for this operation
    (`can_paginate("list_bucket_analytics_configurations")` is False), and a page holds 100 documents.
    """
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_analytics_configurations(**kwargs)
        out += resp.get("AnalyticsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


def _export_cfg(cfg_id: str, dest_arn: str, account: str | None = None,
                prefix: str | None = None, filt: dict | None = None) -> dict:
    """An analytics configuration exporting CSV to `dest_arn`; `account`/`prefix`/`filt` only when given.

    Each optional member is OMITTED rather than sent empty when not given, because omission is what
    several of these checks are about.
    """
    s3dest: dict = {"Format": "CSV", "Bucket": dest_arn}
    if account is not None:
        s3dest["BucketAccountId"] = account
    if prefix is not None:
        s3dest["Prefix"] = prefix
    cfg: dict = {
        "Id": cfg_id,
        "StorageClassAnalysis": {"DataExport": {
            "OutputSchemaVersion": "V_1",
            "Destination": {"S3BucketDestination": s3dest},
        }},
    }
    if filt is not None:
        cfg["Filter"] = filt
    return cfg


def _dest_arn(ctx, label: str) -> str:
    """A destination bucket ARN for a bucket that is never created.

    Measured on real AWS: PutBucketAnalyticsConfiguration does not resolve the destination, so a
    cross-account export can be declared without access to the other account.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
