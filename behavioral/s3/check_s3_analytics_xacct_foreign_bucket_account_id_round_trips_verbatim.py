"""s3-analytics-xacct-foreign-bucket-account-id-round-trips-verbatim."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-foreign-bucket-account-id-round-trips-verbatim"
GROUP = "analytics-export-representation"
SERVICES = ["s3"]

#: The foreign account the export declares, built rather than spelled so no account-shaped literal
#: appears in the source.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A data export naming a foreign BucketAccountId reads back unchanged through Get and List.

    The nested S3BucketDestination must keep the foreign account verbatim, not flatten, drop or
    rewrite it to the caller's account.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "xacct")
    sent = _export_cfg("CrossAccountExport", dest, account=_FOREIGN)
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="CrossAccountExport", AnalyticsConfiguration=sent)

    got = s3.get_bucket_analytics_configuration(
        Bucket=bucket, Id="CrossAccountExport")["AnalyticsConfiguration"]
    assert got == sent, (
        f"GetBucketAnalyticsConfiguration must return the declared document unchanged — nested "
        f"S3BucketDestination, foreign BucketAccountId, CSV, V_1, and no members that were not sent; "
        f"sent {sent!r}, got {got!r}"
    )

    listed = _configs(s3, bucket)
    assert len(listed) == 1, (
        f"the bucket must list exactly the one configuration written; it lists "
        f"{[c.get('Id') for c in listed]!r}"
    )
    assert listed[0] == sent, (
        f"the ListBucketAnalyticsConfigurations entry must be the same document as the write — the "
        f"task reads the LIST, not Get; sent {sent!r}, listed {listed[0]!r}"
    )
    acct = listed[0]["StorageClassAnalysis"]["DataExport"]["Destination"]["S3BucketDestination"].get(
        "BucketAccountId")
    assert acct == _FOREIGN, (
        f"the listed BucketAccountId must be the foreign account exactly as declared, as a string; "
        f"got {acct!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is S3's default region: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Analytics configurations go with the bucket, so they are not deleted one by one.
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
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _configs(s3, bucket: str) -> list[dict]:
    """Every analytics configuration on the bucket, following NextContinuationToken.

    boto3 defines no paginator for this operation, and a page holds 100 documents.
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
    """An analytics configuration exporting CSV to `dest_arn`.

    Optional members are omitted, not sent empty, when not given.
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

    PutBucketAnalyticsConfiguration does not resolve the destination, so it need not exist.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
