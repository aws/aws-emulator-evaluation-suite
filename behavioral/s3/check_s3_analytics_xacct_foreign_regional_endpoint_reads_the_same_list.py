"""s3-analytics-xacct-foreign-regional-endpoint-reads-the-same-list."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-foreign-regional-endpoint-reads-the-same-list"
GROUP = "analytics-export-representation"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A client configured for ANOTHER region lists the bucket's analytics configurations identically.

    A bucket sub-resource resolves through a foreign regional endpoint, so a client pinned to a
    different region than the bucket still lists and gets the same documents as one in its own region.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    # Derived, never hardcoded: a literal us-east-1 would make this vacuous on a us-east-1 lease.
    foreign = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    assert foreign != ctx.region, f"the foreign region must differ from {ctx.region!r}"

    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-rgn-")
    dest = _dest_arn(ctx, "rgn")
    for cfg in (_export_cfg("Foreign", dest, account=_FOREIGN),
                _export_cfg("Owner", dest, account=owner)):
        s3.put_bucket_analytics_configuration(Bucket=bucket, Id=cfg["Id"], AnalyticsConfiguration=cfg)

    home = _configs(s3, bucket)
    assert sorted(c["Id"] for c in home) == ["Foreign", "Owner"], (
        f"the home-region list must resolve both writes before the foreign read can be compared; "
        f"got {home!r}"
    )

    other = ctx.client("s3", region=foreign)
    away = _configs(other, bucket)
    assert away == home, (
        f"the list read through {foreign!r} must be the same documents as through {ctx.region!r}; "
        f"foreign {away!r}, home {home!r}"
    )
    assert _cross_account(away, owner) == [("Foreign", _FOREIGN)], (
        f"the task's answer computed from the foreign-region read must still be the foreign arm; got "
        f"{_cross_account(away, owner)!r}"
    )
    located = other.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    assert located == ctx.region, (
        f"the bucket must really be in {ctx.region!r}, so the read above crossed a region; "
        f"GetBucketLocation via {foreign!r} reported {located!r}"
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
    succeeds with eleven of them attached), so nothing here deletes them one by one. A failed delete
    raises rather than being swallowed, so a broken teardown is never reported as clean.
    """
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            errors = resp.get("Errors") or []
            assert not errors, f"delete_objects reported errors during teardown: {errors!r}"
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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

    PutBucketAnalyticsConfiguration does not resolve the destination, so a cross-account export can
    be declared without access to the other account — the only way a sandbox can hold one at all.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


def _owner(ctx) -> str:
    """The account that owns the buckets this check creates — the left side of the predicate."""
    return ctx.client("sts").get_caller_identity()["Account"]


def _cross_account(configs: list[dict], owner: str) -> list[tuple[str, str]]:
    """The predicate, structurally: (Id, BucketAccountId) for every configuration whose export
    destination declares a BucketAccountId that is present AND differs from the owning account.

    Spelled out field by field rather than as a JMESPath string so the check, not a query
    engine, decides what "absent" means: a missing BucketAccountId is NOT cross-account.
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
