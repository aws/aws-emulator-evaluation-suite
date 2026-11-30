"""s3-analytics-xacct-list-rejected-for-a-bucket-that-does-not-exist."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-list-rejected-for-a-bucket-that-does-not-exist"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns with this refusal.
_NO_SUCH_BUCKET_MSG = 'The specified bucket does not exist'

#: The foreign account the export declares: a twelve-digit placeholder, built rather than
#: spelled so no account-shaped literal appears in the source.
_FOREIGN = "1" * 12


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBucketAnalyticsConfigurations on a bucket that does not exist is NoSuchBucket with
    S3's exact message, not an empty list; the same call on an existing bucket lists its
    configuration."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Present",
        AnalyticsConfiguration=_export_cfg("Present", _dest_arn(ctx, "nob"), account=_FOREIGN))
    missing = ctx.unique_name("sim2real-scn-ana-never-")

    code, message = _error(lambda: s3.list_bucket_analytics_configurations(Bucket=missing))
    assert code == "NoSuchBucket", (
        f"listing analytics configurations on a bucket that was never created must be rejected "
        f"NoSuchBucket; got {code!r}"
    )
    assert message == _NO_SUCH_BUCKET_MSG, (
        f"the NoSuchBucket refusal must carry the exact message {_NO_SUCH_BUCKET_MSG!r}; "
        f"got {message!r}"
    )

    # Positive control: the bucket that exists lists its configuration.
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == ["Present"], f"the control list on an existing bucket must return its configuration; got {ids!r}"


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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
