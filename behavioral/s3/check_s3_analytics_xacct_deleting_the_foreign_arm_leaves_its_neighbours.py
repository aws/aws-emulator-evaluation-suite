"""s3-analytics-xacct-deleting-the-foreign-arm-leaves-its-neighbours."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-deleting-the-foreign-arm-leaves-its-neighbours"
GROUP = "analytics-export-derivation"
SERVICES = ["s3"]

#: The foreign account the export declares: a twelve-digit placeholder, built rather than
#: spelled so no account-shaped literal appears in the source.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteBucketAnalyticsConfiguration removes only the addressed cross-account configuration:
    the two neighbouring configurations stay identical and the cross-account predicate then
    selects nothing."""
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "del")
    arms = [
        _export_cfg("Foreign", dest, account=_FOREIGN),
        _export_cfg("Owner", dest, account=owner),
        {"Id": "NoExport", "StorageClassAnalysis": {}},
    ]
    for cfg in arms:
        s3.put_bucket_analytics_configuration(Bucket=bucket, Id=cfg["Id"], AnalyticsConfiguration=cfg)
    before = _configs(s3, bucket)
    assert _cross_account(before, owner) == [("Foreign", _FOREIGN)], (
        f"before the delete the predicate must select the foreign arm; got "
        f"{_cross_account(before, owner)!r}"
    )

    s3.delete_bucket_analytics_configuration(Bucket=bucket, Id="Foreign")
    after = _configs(s3, bucket)
    assert sorted(after, key=lambda c: c["Id"]) == sorted(arms[1:], key=lambda c: c["Id"]), (
        f"the delete must remove the foreign arm ONLY and leave both neighbours unchanged; expected "
        f"{arms[1:]!r}, the bucket lists {after!r}"
    )
    assert _cross_account(after, owner) == [], (
        f"with the foreign arm gone the predicate must select nothing; it selected "
        f"{_cross_account(after, owner)!r}"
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
    """Delete every object version and delete marker, then the bucket.
    Analytics configurations are bucket sub-resources and go with it, so none are deleted here."""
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
    Hand-rolled: boto3 defines no paginator for this operation, and a page holds 100 documents."""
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
    Optional members are omitted rather than sent empty, since omission is what some checks test."""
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
    PutBucketAnalyticsConfiguration does not resolve the destination, so a cross-account export
    can be declared without access to the other account."""
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


def _owner(ctx) -> str:
    """The account that owns the buckets this check creates."""
    return ctx.client("sts").get_caller_identity()["Account"]


def _cross_account(configs: list[dict], owner: str) -> list[tuple[str, str]]:
    """(Id, BucketAccountId) for every configuration whose export destination declares a
    BucketAccountId that is present and differs from the owning account; a missing one is not
    cross-account."""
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
