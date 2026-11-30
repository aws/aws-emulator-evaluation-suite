"""s3-analytics-xacct-omitted-bucket-account-id-stays-absent."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-omitted-bucket-account-id-stays-absent"
GROUP = "analytics-export-representation"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An export that omits BucketAccountId reads back WITHOUT one — not filled in with the owner.

    The control, an explicit owner-account declaration, must still be reported, so a store that never
    returns the member at all fails too.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "omit")

    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="NoAccount", AnalyticsConfiguration=_export_cfg("NoAccount", dest))
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="OwnerAccount",
        AnalyticsConfiguration=_export_cfg("OwnerAccount", dest, account=owner))

    by_id = {c["Id"]: c for c in _configs(s3, bucket)}
    assert sorted(by_id) == ["NoAccount", "OwnerAccount"], (
        f"the bucket must list exactly the two configurations written; it lists {sorted(by_id)!r}"
    )

    omitted = by_id["NoAccount"]["StorageClassAnalysis"]["DataExport"]["Destination"][
        "S3BucketDestination"]
    assert "BucketAccountId" not in omitted, (
        f"an export written WITHOUT BucketAccountId must read back without the member — not with the "
        f"owner's account filled in, not with a null; the destination reads {omitted!r}"
    )
    assert sorted(omitted) == ["Bucket", "Format"], (
        f"the omitted-account destination must carry exactly Bucket and Format; got {sorted(omitted)!r}"
    )

    explicit = by_id["OwnerAccount"]["StorageClassAnalysis"]["DataExport"]["Destination"][
        "S3BucketDestination"]
    assert explicit.get("BucketAccountId") == owner, (
        f"the control: an export declaring the OWNER's account explicitly must report it, so the "
        f"absence above is an omission preserved and not a member the store never returns; the "
        f"destination reads {explicit!r}"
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
    except Exception as exc:  # noqa: BLE001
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
    cross-account export can be declared without access to the other account — which is the only way
    a sandbox can hold one at all.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


def _owner(ctx) -> str:
    """The account that owns the buckets this check creates — the left side of the predicate."""
    return ctx.client("sts").get_caller_identity()["Account"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
