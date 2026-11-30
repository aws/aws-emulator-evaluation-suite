"""s3-analytics-xacct-put-rejected-for-an-empty-bucket-account-id."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-rejected-for-an-empty-bucket-account-id"
GROUP = "analytics-export-derivation"
SERVICES = ["s3"]

#: The foreign account the export declares, built rather than spelled so no account-shaped literal
#: appears in the source.
_FOREIGN = "1" * 12


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit empty-string BucketAccountId is MalformedXML and stores nothing — present-but-empty
    is invalid, unlike omitting the member — while a well-formed foreign id and an omitted one both
    still write, and the cross-account predicate still tells the two controls apart.
    """
    s3 = ctx.client("s3")
    owner = _owner(ctx)
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    dest = _dest_arn(ctx, "part")

    bad = _export_cfg("Empty", dest, account="")
    code, message = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Empty", AnalyticsConfiguration=bad))
    assert (code, message) == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), (
        f"an empty-string BucketAccountId must be rejected MalformedXML with S3's own message; got "
        f"{(code, message)!r}"
    )
    after_reject = [c["Id"] for c in _configs(s3, bucket)]
    assert after_reject == [], f"the rejected write must store nothing; the bucket lists {after_reject!r}"

    # Positive controls on the same bucket: a well-formed foreign id and an omitted member both write,
    # and the predicate must still select only the foreign one.
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Foreign", AnalyticsConfiguration=_export_cfg("Foreign", dest, account=_FOREIGN))
    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id="Unstated", AnalyticsConfiguration=_export_cfg("Unstated", dest))

    listed = _configs(s3, bucket)
    assert sorted(c["Id"] for c in listed) == ["Foreign", "Unstated"], (
        f"only the two valid controls must be stored; the bucket lists "
        f"{sorted(c['Id'] for c in listed)!r}"
    )
    hits = _cross_account(listed, owner)
    assert hits == [("Foreign", _FOREIGN)], (
        f"the cross-account predicate (BucketAccountId present and not the owner) must select only the "
        f"foreign control; it selected {hits!r} from {listed!r}"
    )


# ===== helpers =====
def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "audit"}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises.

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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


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
