"""s3-csv-get-object-tag-count-follows-the-object-tag-set."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-csv-get-object-tag-count-follows-the-object-tag-set"
GROUP = "csv-object-cli"
SERVICES = ["s3"]

_TAGS = [{"Key": "dataset", "Value": "people"}, {"Key": "owner", "Value": "analytics"}]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetObject on the CSV omits TagCount while it is untagged, reports 2 after PutObjectTagging and
    omits it again after DeleteObjectTagging, with the body and VersionId unchanged throughout.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-tag-")
    version = _seed(s3, bucket)["VersionId"]

    untagged = _get(s3, bucket)
    assert untagged == (None, _CSV, version), (
        f"an untagged object's GET must carry no TagCount; got (TagCount, body, VersionId) {untagged!r}"
    )

    put = s3.put_object_tagging(Bucket=bucket, Key=_KEY, Tagging={"TagSet": _TAGS})
    assert put.get("VersionId") == version, (
        f"tagging must address the current version {version!r}, not mint one; got {put.get('VersionId')!r}"
    )
    tagged = _get(s3, bucket)
    assert tagged == (2, _CSV, version), (
        f"after tagging two keys GET must report TagCount 2 on the same bytes and version; got {tagged!r}"
    )
    head = s3.head_object(Bucket=bucket, Key=_KEY)
    assert head.get("TagCount") == 2, f"HeadObject must agree on TagCount 2; got {head.get('TagCount')!r}"
    versions = s3.list_object_versions(Bucket=bucket, Prefix=_KEY)["Versions"]
    assert [v["VersionId"] for v in versions] == [version], (
        f"tagging must not add a version; listed {[v['VersionId'] for v in versions]!r}"
    )

    s3.delete_object_tagging(Bucket=bucket, Key=_KEY)
    cleared = _get(s3, bucket)
    assert cleared == (None, _CSV, version), (
        f"after DeleteObjectTagging GET must carry no TagCount again; got {cleared!r}"
    )


def _get(s3, bucket: str) -> tuple:
    """(TagCount or None, body bytes, VersionId) of an unqualified GetObject on the CSV."""
    resp = s3.get_object(Bucket=bucket, Key=_KEY)
    return resp.get("TagCount"), resp["Body"].read(), resp.get("VersionId")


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
    """A fresh bucket under ctx.unique_name whose teardown is registered right after the create."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name, **extra}
    # us-east-1 is S3's region-pinned default: CreateBucket rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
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


#: The CSV the scenario reads back: a header and three rows, no trailing newline.
_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_KEY = "sample.csv"


def _estate_bucket(ctx, s3, prefix: str) -> str:
    """A versioned bucket whose default encryption is SSE-KMS with the AWS managed key."""
    bucket = _new_bucket(ctx, s3, prefix)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]},
    )
    return bucket


def _seed(s3, bucket: str, body: bytes = _CSV, **kwargs) -> dict:
    """PutObject the CSV with the Content-Type a .csv upload carries."""
    return s3.put_object(Bucket=bucket, Key=_KEY, Body=body, ContentType="text/csv", **kwargs)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
