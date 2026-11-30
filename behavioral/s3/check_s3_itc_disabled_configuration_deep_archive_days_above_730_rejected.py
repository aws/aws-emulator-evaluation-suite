"""s3-itc-disabled-configuration-deep-archive-days-above-730-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-itc-disabled-configuration-deep-archive-days-above-730-rejected"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Disabled configuration is still validated: DEEP_ARCHIVE_ACCESS at 731 days is InvalidAccessTier.

    The 730-day ceiling is accepted and listed as Disabled, and the refused re-put under the same Id
    leaves that stored document unchanged.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-dis-")
    stored = {
        "Id": "paused",
        "Status": "Disabled",
        "Filter": {"Prefix": "archive/"},
        "Tierings": [{"Days": 730, "AccessTier": "DEEP_ARCHIVE_ACCESS"}],
    }
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=stored["Id"], IntelligentTieringConfiguration=stored)
    got = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=stored["Id"])["IntelligentTieringConfiguration"]
    assert got == stored, f"the 730-day Disabled document must be accepted and read back verbatim {stored!r}; got {got!r}"

    over = dict(stored, Tierings=[{"Days": 731, "AccessTier": "DEEP_ARCHIVE_ACCESS"}])
    err = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=over["Id"], IntelligentTieringConfiguration=over))
    assert err == ("InvalidAccessTier", "Days specified in DEEP_ARCHIVE_ACCESS tier should not be more than 730."), (
        f"DEEP_ARCHIVE_ACCESS at 731 days must be refused even on a Disabled configuration; got {err!r}"
    )

    entries = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket).get(
        "IntelligentTieringConfigurationList")
    assert entries == [stored], (
        f"the refused re-put must leave the stored Disabled document as the only entry {stored!r}; "
        f"List reports {entries!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one region whose CreateBucket rejects a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket.
    """
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} version(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
