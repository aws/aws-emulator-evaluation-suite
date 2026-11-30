"""s3-itc-put-rejected-for-duplicate-tag-keys-in-an-and-filter."""

from __future__ import annotations

from behavioral_harness import tags

from botocore.exceptions import ClientError


CHECK = "s3-itc-put-rejected-for-duplicate-tag-keys-in-an-and-filter"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Put whose And filter repeats a tag key with two values is InvalidAnd (400).

    Tag keys inside one And must be unique; two values for one key can never both match an object.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-neg-")
    control = {"Id": "scenario-shape", "Status": "Enabled", "Filter": {"And": {"Prefix": "documents/", "Tags": [{"Key": "department", "Value": "finance"}]}}, "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    _put(s3, bucket, control)
    stored = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=control["Id"])["IntelligentTieringConfiguration"]
    assert stored == control, f"the positive control must be accepted and read back verbatim; got {stored!r}"

    dup_key = "department"
    bad = {"Id": "dup-keys", "Status": "Enabled", "Filter": {"And": {"Tags": [{"Key": dup_key, "Value": "finance"}, {"Key": dup_key, "Value": "legal"}]}}, "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    code, message, status = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=bad["Id"], IntelligentTieringConfiguration=bad))
    assert code == "InvalidAnd", f"the refused document must be InvalidAnd; got {code!r}"
    assert message == f"All Tag Keys in an And must be unique. Found duplicate entry for {dup_key}.", (
        f"InvalidAnd must name the duplicated key; got {message!r}")
    assert status == 400, f"InvalidAnd must carry HTTP 400; got {status!r}"

    ids = [e["Id"] for e in _list_page(s3, bucket).get("IntelligentTieringConfigurationList") or []]
    assert ids == [control["Id"]], f"a refused Put must store nothing; the bucket lists {ids!r}"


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


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) fn() raises. Raises when the call SUCCEEDS: real AWS refuses it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
