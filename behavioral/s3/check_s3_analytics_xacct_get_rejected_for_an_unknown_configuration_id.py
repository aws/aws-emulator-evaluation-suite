"""s3-analytics-xacct-get-rejected-for-an-unknown-configuration-id."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-get-rejected-for-an-unknown-configuration-id"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares: a twelve-digit placeholder, built rather than
#: spelled so no account-shaped literal appears in the source.
_FOREIGN = "1" * 12


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketAnalyticsConfiguration on an unwritten Id is NoSuchConfiguration even when the
    bucket holds another configuration; the written Id still returns its document and is the
    only one listed."""
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    sent = _export_cfg("Present", _dest_arn(ctx, "unk"), account=_FOREIGN)
    s3.put_bucket_analytics_configuration(Bucket=bucket, Id="Present", AnalyticsConfiguration=sent)

    code, message = _rejection(lambda: s3.get_bucket_analytics_configuration(Bucket=bucket, Id="Absent"))
    assert code == "NoSuchConfiguration", (
        f"Get on an Id never written must be rejected NoSuchConfiguration even though the bucket holds "
        f"another configuration; got {code!r}"
    )
    assert message == "The specified configuration does not exist.", (
        f"NoSuchConfiguration must carry S3's own message; got {message!r}"
    )

    # Positive control: the Id that was written resolves to its document.
    got = s3.get_bucket_analytics_configuration(Bucket=bucket, Id="Present")["AnalyticsConfiguration"]
    assert got == sent, f"the control Get on the written Id must return it; sent {sent!r}, got {got!r}"
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == ["Present"], f"the failed Get must not have changed the bucket; it lists {ids!r}"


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


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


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
