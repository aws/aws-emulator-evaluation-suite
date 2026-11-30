"""s3-analytics-xacct-put-rejected-for-a-region-qualified-destination-arn."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-rejected-for-a-region-qualified-destination-arn"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12

#: Put's refusal of a destination ARN that carries a region segment, as real S3 returns it.
_REGION_QUALIFIED_ERROR = ("InvalidDestination", "Bucket ARN should not specify a region.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A destination ARN carrying a region segment is InvalidDestination — bucket ARNs are regionless.

    `arn:aws:s3:us-west-2::name` is well-formed as an ARN and wrong as a bucket ARN: an emulator that
    only checks for the `arn:aws:s3:` prefix accepts this one.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "rq")
    qualified = dest.replace("arn:aws:s3:::", f"arn:aws:s3:{ctx.region}::", 1)
    assert qualified != dest, f"the region-qualified ARN must differ from {dest!r}"

    got = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Qualified",
        AnalyticsConfiguration=_export_cfg("Qualified", qualified, account=_FOREIGN)))
    assert got == _REGION_QUALIFIED_ERROR, (
        f"a region-qualified destination ARN {qualified!r} must be rejected {_REGION_QUALIFIED_ERROR!r}; "
        f"got {got!r}"
    )
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == [], f"the rejected write must store nothing; the bucket lists {ids!r}"

    # Positive control: the regionless form of the same ARN is accepted.
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Regionless",
        AnalyticsConfiguration=_export_cfg("Regionless", dest, account=_FOREIGN))
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == ["Regionless"], f"the control write with a regionless ARN must be listed; got {ids!r}"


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
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
