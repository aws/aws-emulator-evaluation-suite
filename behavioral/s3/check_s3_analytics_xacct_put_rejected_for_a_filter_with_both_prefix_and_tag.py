"""s3-analytics-xacct-put-rejected-for-a-filter-with-both-prefix-and-tag."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-rejected-for-a-filter-with-both-prefix-and-tag"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares.
_FOREIGN = "1" * 12

#: The exact message real AWS returns for a schema-invalid Filter document.
_MALFORMED_XML_MSG = (
    "The XML you provided was not well-formed or did not validate against our "
    "published schema"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A reput carrying both Prefix and Tag at the Filter's top level is MalformedXML and leaves the
    existing configuration under that Id untouched; nesting the same two predicates under And is
    accepted and replaces it.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "flt")
    tag = {"Key": "team", "Value": "analytics"}

    # Positive control: a valid Prefix-only export lands under "Target".
    original = _export_cfg("Target", dest, account=_FOREIGN, filt={"Prefix": "logs/"})
    s3.put_bucket_analytics_configuration(Bucket=bucket, Id="Target", AnalyticsConfiguration=original)
    before = _configs(s3, bucket)
    assert before == [original], f"the control write must land before the break is meaningful; got {before!r}"

    # Break exactly one thing: reput the same Id with Prefix and Tag side by side, no And.
    code, message = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Target",
        AnalyticsConfiguration=_export_cfg(
            "Target", dest, account=_FOREIGN, filt={"Prefix": "logs/", "Tag": tag})))
    assert (code, message) == ("MalformedXML", _MALFORMED_XML_MSG), (
        f"a Filter with both Prefix and Tag at the top level must be rejected with "
        f"('MalformedXML', {_MALFORMED_XML_MSG!r}); got {(code, message)!r}"
    )

    # Effect absent: the rejected reput must not have touched the existing configuration.
    after = _configs(s3, bucket)
    assert after == before, f"the rejected reput changed the stored configuration from {before!r} to {after!r}"

    # Restore: the identical two predicates, nested under And, are accepted and replace it.
    filt = {"And": {"Prefix": "logs/", "Tags": [tag]}}
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Target",
        AnalyticsConfiguration=_export_cfg("Target", dest, account=_FOREIGN, filt=filt))
    listed = _configs(s3, bucket)
    assert [(c["Id"], c.get("Filter")) for c in listed] == [("Target", filt)], (
        f"the restoring reput with both predicates under And must replace the filter; got {listed!r}"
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
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises.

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
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises; RAISES when the call unexpectedly succeeds.
    """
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
