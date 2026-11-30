"""s3-analytics-xacct-only-put-validates-the-config-id-pattern."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-only-put-validates-the-config-id-pattern"
GROUP = "analytics-export-rejected"
SERVICES = ["s3"]

#: The foreign account the export declares. A twelve-digit placeholder, built rather than spelled so
#: no account-shaped literal appears in the source.
_FOREIGN = "1" * 12


#: Put's refusal of a configuration Id outside `^[a-zA-Z0-9-_.]+$`, as real S3 returns it.
_BAD_ID_ERROR = ("InvalidConfigId", "Config Id does not match the pattern ^[a-zA-Z0-9\\-_.]+$")

#: Get and Delete never validate the pattern; an unmatched Id of any shape is a plain not-found.
_NO_SUCH_CONFIG = ("NoSuchConfiguration", "The specified configuration does not exist.")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only Put validates the config Id pattern; Get and Delete treat any unmatched Id as not-found.

    A space or `/` makes Put answer InvalidConfigId, but the same Id handed to Get or Delete on an
    otherwise-empty bucket is NoSuchConfiguration: those two never run the pattern check at all.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-")
    bad = "bad id/x"

    got = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id=bad, AnalyticsConfiguration=_export_cfg(bad, _dest_arn(ctx, "pat"), account=_FOREIGN)))
    assert got == _BAD_ID_ERROR, (
        f"Put on a malformed Id must be rejected {_BAD_ID_ERROR!r}; got {got!r}"
    )
    got = _error(lambda: s3.get_bucket_analytics_configuration(Bucket=bucket, Id=bad))
    assert got == _NO_SUCH_CONFIG, (
        f"Get never validates the pattern, so the same malformed Id must be {_NO_SUCH_CONFIG!r}, not "
        f"InvalidConfigId, on an empty bucket; got {got!r}"
    )
    got = _error(lambda: s3.delete_bucket_analytics_configuration(Bucket=bucket, Id=bad))
    assert got == _NO_SUCH_CONFIG, (
        f"Delete never validates the pattern either, so the malformed Id must be {_NO_SUCH_CONFIG!r}, not "
        f"InvalidConfigId, on an empty bucket; got {got!r}"
    )

    # Positive control: a well-formed Id is written, then read and removed through the same calls.
    good = "Az09-_.x"
    sent = _export_cfg(good, _dest_arn(ctx, "pat"), account=_FOREIGN)
    s3.put_bucket_analytics_configuration(Bucket=bucket, Id=good, AnalyticsConfiguration=sent)
    got_cfg = s3.get_bucket_analytics_configuration(Bucket=bucket, Id=good)["AnalyticsConfiguration"]
    assert got_cfg == sent, f"the control Get on the written Id must return it; sent {sent!r}, got {got_cfg!r}"
    s3.delete_bucket_analytics_configuration(Bucket=bucket, Id=good)
    ids = [c["Id"] for c in _configs(s3, bucket)]
    assert ids == [], f"the control Delete must remove the only configuration; the bucket lists {ids!r}"


# ===== helpers (self-contained) =====
def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
    """The AWS (code, message) fn() raises; RAISES when the call unexpectedly succeeds.

    A target accepting input real AWS rejects is the strongest signal there is, and returning a
    falsy sentinel would disguise it as something that reads like a naming difference.
    """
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
