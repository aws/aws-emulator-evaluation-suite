"""s3-analytics-xacct-put-rejected-past-one-thousand-configurations."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-rejected-past-one-thousand-configurations"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12

_LIMIT_MESSAGE = "You have attempted to create more configurations than the 1000 allowed."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The 1001st analytics configuration on a bucket is TooManyConfigurations; replacing one at the limit is not.

    A bucket holds at most 1000 analytics configurations, counted by distinct Id rather than by write:
    a new Id past the limit is refused, but a re-put of an existing Id at the limit still succeeds.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-lim-")
    for i in range(1000):
        cfg_id = f"c{i:04d}"
        s3.put_bucket_analytics_configuration(
            Bucket=bucket, Id=cfg_id, AnalyticsConfiguration={"Id": cfg_id, "StorageClassAnalysis": {}})

    code, message = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="c1000",
        AnalyticsConfiguration=_export_cfg("c1000", _dest_arn(ctx, "lim"), account=_FOREIGN)))
    assert (code, message) == ("TooManyConfigurations", _LIMIT_MESSAGE), (
        f"a NEW configuration Id past the 1000-per-bucket limit must be rejected with the "
        f"1,000-configuration limit message; got {(code, message)!r}"
    )
    listed = _configs(s3, bucket)
    assert len(listed) == 1000, (
        f"the effect must be absent: the bucket must still hold exactly 1000 configurations; it holds "
        f"{len(listed)}"
    )
    assert "c1000" not in {c["Id"] for c in listed}, "the rejected Id must not be listed"

    # Positive control: a re-put of an EXISTING Id at the limit is a replace and is accepted.
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="c0000",
        AnalyticsConfiguration=_export_cfg("c0000", _dest_arn(ctx, "lim"), account=_FOREIGN))
    listed = _configs(s3, bucket)
    assert len(listed) == 1000, f"a replace at the limit must not change the count; it is {len(listed)}"
    assert _cross_account(listed, owner) == [("c0000", _FOREIGN)], (
        f"the replaced configuration must now be the bucket's only cross-account export; the predicate "
        f"selected {_cross_account(listed, owner)!r}"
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
    """Delete every object VERSION and delete marker, then the bucket; raise unless already gone.

    Analytics configurations are bucket sub-resources and go with the bucket, so nothing here
    deletes them one by one.
    """
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; RAISES when the call unexpectedly succeeds.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call SUCCEEDED where real AWS rejects it; it returned {result!r}")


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
    be declared without access to the other account.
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
