"""s3-itc-put-rejected-when-the-document-id-differs-from-the-query-id."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-itc-put-rejected-when-the-document-id-differs-from-the-query-id"
GROUP = "itc-config-rejected"
SERVICES = ["s3"]

#: The exact message real AWS returns for the refused mismatched Put.
_MALFORMED_XML_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
#: The exact message real AWS returns for a Get of an id that was never stored.
_NO_SUCH_CONFIGURATION_MSG = "The specified configuration does not exist."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A document Id differing from the `id` query parameter is MalformedXML and stores nothing.

    Matching ids are then accepted and the document round-trips.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-neg-")
    control = {"Id": "same", "Status": "Enabled", "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    _put(s3, bucket, control)
    stored = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=control["Id"])["IntelligentTieringConfiguration"]
    assert stored == control, f"the positive control must be accepted and read back verbatim; got {stored!r}"

    bad = {"Id": "body-id", "Status": "Enabled", "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]}
    code, message, status = _error(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id='query-id', IntelligentTieringConfiguration=bad))
    assert (code, message) == ("MalformedXML", _MALFORMED_XML_MSG), (
        f"the refused document must be MalformedXML with the exact schema-validation message; "
        f"got {(code, message)!r}"
    )
    assert status == 400, f"MalformedXML must carry HTTP 400; got {status!r}"
    for cid in ("query-id", "body-id"):
        gone, gone_msg, _ = _error(lambda c=cid: s3.get_bucket_intelligent_tiering_configuration(Bucket=bucket, Id=c))
        assert (gone, gone_msg) == ("NoSuchConfiguration", _NO_SUCH_CONFIGURATION_MSG), (
            f"neither Id may have been stored; Get {cid!r} answered {(gone, gone_msg)!r}"
        )
    ids = [e["Id"] for e in _list_page(s3, bucket).get("IntelligentTieringConfigurationList") or []]
    assert ids == [control["Id"]], f"a refused Put must store nothing; the bucket lists {ids!r}"


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
    s3 = ctx.client("s3")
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
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
