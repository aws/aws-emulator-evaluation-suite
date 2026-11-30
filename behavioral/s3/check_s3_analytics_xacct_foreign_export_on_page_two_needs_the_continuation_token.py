"""s3-analytics-xacct-foreign-export-on-page-two-needs-the-continuation-token."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-foreign-export-on-page-two-needs-the-continuation-token"
GROUP = "analytics-export-derivation"
SERVICES = ["s3"]

#: The foreign account the export declares, built rather than spelled so no account-shaped literal
#: appears in the source.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A foreign export sorted 101st is absent from page one and found only by following the token.

    ListBucketAnalyticsConfigurations returns at most 100 documents per page and boto3 does not
    paginate it, so a single-call reader would miss the export.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-pg-")
    for i in range(100):
        cfg_id = f"cfg-{i:03d}"
        s3.put_bucket_analytics_configuration(
            Bucket=bucket, Id=cfg_id,
            AnalyticsConfiguration={"Id": cfg_id, "StorageClassAnalysis": {}})
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="zz-foreign",
        AnalyticsConfiguration=_export_cfg("zz-foreign", _dest_arn(ctx, "pg"), account=_FOREIGN))

    first = s3.list_bucket_analytics_configurations(Bucket=bucket)
    page1 = first.get("AnalyticsConfigurationList") or []
    assert len(page1) == 100, f"page one must hold exactly 100 documents; it holds {len(page1)}"
    assert first.get("IsTruncated") is True, (
        f"page one of 101 configurations must be truncated; IsTruncated={first.get('IsTruncated')!r}"
    )
    assert first.get("NextContinuationToken"), (
        f"a truncated page must carry a NextContinuationToken; the body keys are "
        f"{sorted(k for k in first if k != 'ResponseMetadata')!r}"
    )
    assert _cross_account(page1, owner) == [], (
        f"page one must hold no cross-account export, so a single-call reader answers 'none'; it "
        f"selected {_cross_account(page1, owner)!r}"
    )

    second = s3.list_bucket_analytics_configurations(
        Bucket=bucket, ContinuationToken=first["NextContinuationToken"])
    page2 = second.get("AnalyticsConfigurationList") or []
    assert second.get("IsTruncated") is False, (
        f"page two is the last page; IsTruncated={second.get('IsTruncated')!r}"
    )
    assert _cross_account(page2, owner) == [("zz-foreign", _FOREIGN)], (
        f"the foreign export must be on page two and only there; page two selected "
        f"{_cross_account(page2, owner)!r} from ids {[c.get('Id') for c in page2]!r}"
    )
    ids = [c["Id"] for c in page1 + page2]
    assert len(ids) == 101 and len(set(ids)) == 101, (
        f"the two pages together must hold all 101 configurations once each; they hold {len(ids)} "
        f"entries, {len(set(ids))} distinct"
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


def _owner(ctx) -> str:
    """The account that owns the buckets this check creates."""
    return ctx.client("sts").get_caller_identity()["Account"]


def _cross_account(configs: list[dict], owner: str) -> list[tuple[str, str]]:
    """(Id, BucketAccountId) of every configuration exporting to an account other than the owner.

    Walked field by field so a missing BucketAccountId is not counted as cross-account.
    """
    hits = []
    for cfg in configs:
        dest = (((cfg.get("StorageClassAnalysis") or {}).get("DataExport") or {})
                .get("Destination") or {}).get("S3BucketDestination") or {}
        acct = dest.get("BucketAccountId")
        if acct is not None and acct != owner:
            hits.append((cfg["Id"], acct))
    return sorted(hits)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
