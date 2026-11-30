"""s3-csvcols-get-object-returns-a-bom-crlf-utf8-csv-and-its-charset-verbatim."""

from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-csvcols-get-object-returns-a-bom-crlf-utf8-csv-and-its-charset-verbatim"
GROUP = "derived-answer"
SERVICES = ["s3"]

#: A spreadsheet export: UTF-8 byte-order mark, CRLF line ends, multi-byte column names.
_SEED_KEY = "products-export.csv"
_SEED_BYTES = (
    b"\xef\xbb\xbf"
    + "product_id,Désignation,Größe,类别\r\nPROD001,Café crème,L,饮料\r\nPROD002,Thé,M,饮料".encode()
)
_CONTENT_TYPE = "text/csv; charset=utf-8"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A BOM-prefixed, CRLF, multi-byte UTF-8 CSV downloads byte for byte with its charset Content-Type,
    a ContentLength and listed Size counted in bytes, and an ETag that is the bytes' MD5.
    """
    s3 = ctx.client("s3")
    bucket = _carve_estate(ctx, s3)
    assert len(_SEED_BYTES) != len(_SEED_BYTES.decode("utf-8")), "test setup: the seed must be multi-byte"
    s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED_BYTES, ContentType=_CONTENT_TYPE)

    resp = s3.get_object(Bucket=bucket, Key=_SEED_KEY)
    body = resp["Body"].read()
    assert body == _SEED_BYTES, (
        f"the download must equal the stored bytes, BOM and CRLF included; got {body[:40]!r}..."
    )
    md5 = f'"{hashlib.md5(_SEED_BYTES).hexdigest()}"'
    got = (resp["ContentType"], resp["ContentLength"], resp["ETag"])
    want = (_CONTENT_TYPE, len(_SEED_BYTES), md5)
    assert got == want, (
        f"GetObject must report (ContentType, ContentLength in bytes, MD5 ETag) {want!r}; got {got!r}"
    )
    header = body.decode("utf-8-sig").split("\r\n")[0].split(",")
    assert header == ["product_id", "Désignation", "Größe", "类别"], (
        f"the decoded header must name the four columns; got {header!r}"
    )

    listed = s3.list_objects_v2(Bucket=bucket, Prefix=_SEED_KEY)["Contents"]
    got = [(o["Key"], o["Size"], o["ETag"]) for o in listed]
    assert got == [(_SEED_KEY, len(_SEED_BYTES), md5)], (
        f"the listing must count the same bytes and ETag; got {got!r}"
    )


def _carve_estate(ctx, s3) -> str:
    """A versioned bucket whose default encryption is SSE-S3."""
    bucket = _new_bucket(ctx, s3, "sim2real-scn-csvcols-")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket=bucket,
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
    )
    return bucket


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
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
