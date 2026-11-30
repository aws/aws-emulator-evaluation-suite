"""s3-analytics-xacct-put-with-a-foreign-expected-bucket-owner-denied-and-writes-nothing."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-analytics-xacct-put-with-a-foreign-expected-bucket-owner-denied-and-writes-nothing"
GROUP = "analytics-export-derivation"
SERVICES = ["s3"]

_CFG_ID = "CrossAccountExport"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ExpectedBucketOwner on analytics calls is checked against the bucket's owner, not the export's
    BucketAccountId: naming the export's foreign account is AccessDenied and stores nothing, while
    the owner's own id stores and lists the foreign export verbatim.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-ana-ebo-")
    mine = ctx.account
    foreign = "111122223333"
    cfg = _export_cfg(_CFG_ID, f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-ana-dst-')}", foreign)

    err = _error(lambda: s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id=_CFG_ID, AnalyticsConfiguration=cfg, ExpectedBucketOwner=foreign))
    assert err == ("AccessDenied", 403, "Access Denied"), (
        f"a put guarded by the export's foreign account as ExpectedBucketOwner must be 403 "
        f"AccessDenied 'Access Denied'; got {err!r}"
    )
    after = s3.list_bucket_analytics_configurations(Bucket=bucket)
    assert "AnalyticsConfigurationList" not in after, (
        f"the denied put must store nothing; the list holds {after.get('AnalyticsConfigurationList')!r}"
    )

    s3.put_bucket_analytics_configuration(
        Bucket=bucket, Id=_CFG_ID, AnalyticsConfiguration=cfg, ExpectedBucketOwner=mine)
    listed = s3.list_bucket_analytics_configurations(Bucket=bucket, ExpectedBucketOwner=mine)
    assert listed["AnalyticsConfigurationList"] == [cfg], (
        f"with the owner's id the put must land and list verbatim, foreign BucketAccountId included; "
        f"got {listed['AnalyticsConfigurationList']!r}"
    )

    err = _error(lambda: s3.list_bucket_analytics_configurations(
        Bucket=bucket, ExpectedBucketOwner=foreign))
    assert err == ("AccessDenied", 403, "Access Denied"), (
        f"listing with the foreign account as ExpectedBucketOwner must be 403 AccessDenied "
        f"'Access Denied'; got {err!r}"
    )


def _export_cfg(cfg_id: str, dest_arn: str, account: str) -> dict:
    """A storage-class analysis exporting CSV to ``dest_arn`` in ``account``."""
    return {
        "Id": cfg_id,
        "StorageClassAnalysis": {"DataExport": {
            "OutputSchemaVersion": "V_1",
            "Destination": {"S3BucketDestination": {
                "Format": "CSV", "BucketAccountId": account, "Bucket": dest_arn}},
        }},
    }


# ===== helpers =====
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_bucket(ctx, s3, prefix: str, **extra) -> str:
    """A fresh, tagged bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "audit"}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Abort open uploads, delete every version and delete marker, then the bucket; a failure raises."""
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
            if resp.get("Errors"):
                raise AssertionError(
                    f"could not delete {len(resp['Errors'])} version(s) in {bucket}: "
                    f"{resp['Errors'][:3]!r}"
                )
    s3.delete_bucket(Bucket=bucket)


def _error(fn) -> tuple:
    """(Code, HTTP status, Message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
