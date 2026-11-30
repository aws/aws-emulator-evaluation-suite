"""s3-csv-versioned-in-place-metadata-copy-mints-a-version-and-keeps-the-original."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-csv-versioned-in-place-metadata-copy-mints-a-version-and-keeps-the-original"
GROUP = "csv-object-versions"
SERVICES = ["s3"]

_NEW_TYPE = "text/csv; header=present"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a versioned bucket a CopyObject of the CSV onto itself with MetadataDirective=REPLACE mints a
    new current version with the new metadata and the same bytes; the original keeps its own.
    """
    s3 = ctx.client("s3")
    bucket = _estate_bucket(ctx, s3, "sim2real-csv-ver-")
    v1 = _seed(s3, bucket)["VersionId"]

    copied = s3.copy_object(
        Bucket=bucket, Key=_KEY, CopySource={"Bucket": bucket, "Key": _KEY},
        MetadataDirective="REPLACE", ContentType=_NEW_TYPE, Metadata={"schema": "people-v1"})
    v2 = copied.get("VersionId")
    got = (copied.get("CopySourceVersionId"), v2 not in (None, v1))
    assert got == (v1, True), (
        f"the in-place copy must read version {v1!r} and mint a new one; got "
        f"(CopySourceVersionId, minted) {got!r} with VersionId {v2!r}"
    )

    latest = s3.get_object(Bucket=bucket, Key=_KEY)
    got = (latest.get("VersionId"), latest["ContentType"], latest["Metadata"], latest["Body"].read(),
           latest.get("ServerSideEncryption"))
    want = (v2, _NEW_TYPE, {"schema": "people-v1"}, _CSV, "aws:kms")
    assert got == want, (
        f"the current version must carry the replaced metadata over the same SSE-KMS bytes; want "
        f"{want!r}, got {got!r}"
    )
    old = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=v1)
    got = (old.get("VersionId"), old["ContentType"], old["Metadata"], old["Body"].read())
    assert got == (v1, "text/csv", {}, _CSV), (
        f"the original version must keep its own Content-Type and no user metadata; got {got!r}"
    )
    listed = [(v["VersionId"], v["IsLatest"], v["Size"])
              for v in s3.list_object_versions(Bucket=bucket, Prefix=_KEY)["Versions"]]
    want = [(v2, True, len(_CSV)), (v1, False, len(_CSV))]
    assert listed == want, f"ListObjectVersions must list the copy newest first; want {want!r}, got {listed!r}"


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
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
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
