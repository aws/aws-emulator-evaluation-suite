"""s3-analytics-xacct-put-rejected-for-a-config-id-over-64-characters."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-rejected-for-a-config-id-over-64-characters"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12

#: The exact message S3 returns with the InvalidConfigId refusal.
_INVALID_ID_MSG = "Config Id should not be more than 1 char and less than 64 chars in length"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 65-character configuration Id is refused InvalidConfigId with its exact message, while the
    64-character boundary is accepted.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "len")
    over, limit = "a" * 65, "b" * 64

    code, message = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id=over, AnalyticsConfiguration=_export_cfg(over, dest, account=_FOREIGN)))
    assert code == "InvalidConfigId", f"a 65-character Id must be rejected InvalidConfigId; got {code!r}"
    assert message == _INVALID_ID_MSG, (
        f"the InvalidConfigId refusal must carry the exact message {_INVALID_ID_MSG!r}; got {message!r}"
    )
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == [], f"the rejected write must store nothing; the bucket lists {ids!r}"

    # Positive control at the boundary: exactly 64 characters is accepted.
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id=limit, AnalyticsConfiguration=_export_cfg(limit, dest, account=_FOREIGN))
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == [limit], f"a 64-character Id is at the limit and must be listed; got {[len(i) for i in ids]!r}"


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
    """Delete every object version and delete marker, then the bucket; a failed delete raises.

    Analytics configurations are bucket sub-resources and go with the bucket (measured: DeleteBucket
    succeeds with eleven of them attached), so nothing here deletes them one by one.
    """
    from botocore.exceptions import ClientError

    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise AssertionError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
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

    Measured on real AWS: PutBucketAnalyticsConfiguration does not resolve the destination, so a
    cross-account export can be declared without access to the other account — which is the only way
    a sandbox can hold one at all.
    """
    return f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-' + label + '-')}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
