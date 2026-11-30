"""s3-itc-put-rejected-for-an-and-filter-with-a-single-element."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-itc-put-rejected-for-an-and-filter-with-a-single-element"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]

_MESSAGE = "Number of Prefixes and Tags combined cannot be less than 2. And cannot contain less than 2 elements."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Put whose And filter holds one tag and no prefix is InvalidAnd (400) and leaves an existing
    configuration undisturbed; an And of two tags, the smallest legal one, is accepted.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-neg-")
    control = {"Id": "pair", "Status": "Enabled", "Filter": {"And": {"Tags": [{"Key": "a", "Value": "1"}, {"Key": "b", "Value": "2"}]}}, "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    _put(s3, bucket, control)
    stored = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=control["Id"])["IntelligentTieringConfiguration"]
    assert stored == control, f"the positive control must be accepted and read back verbatim; got {stored!r}"

    bad = {"Id": "lone", "Status": "Enabled", "Filter": {"And": {"Tags": [{"Key": "a", "Value": "1"}]}}, "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    code, message, status = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=bad["Id"], IntelligentTieringConfiguration=bad))
    assert (code, message) == ("InvalidAnd", _MESSAGE), (
        f"the refused document must be InvalidAnd with {_MESSAGE!r}; got {(code, message)!r}"
    )
    assert status == 400, f"InvalidAnd must carry HTTP 400; got {status!r}"

    ids = [e["Id"] for e in _list_page(s3, bucket).get("IntelligentTieringConfigurationList") or []]
    assert ids == [control["Id"]], f"a refused Put must store nothing; the bucket lists {ids!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named, tagged bucket whose empty-and-delete teardown is registered immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; anything but NoSuchBucket raises.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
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
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
