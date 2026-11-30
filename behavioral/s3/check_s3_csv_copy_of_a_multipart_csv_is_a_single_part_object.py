"""s3-csv-copy-of-a-multipart-csv-is-a-single-part-object."""

from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-csv-copy-of-a-multipart-csv-is-a-single-part-object"
GROUP = "csv-object-parts"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """CopyObject of a two-part CSV writes a single-part object: its ETag is the MD5 of the bytes,
    PartNumber=2 on it is InvalidPartNumber, and PartNumber=1 returns the whole copy.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Object.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-csv-mpu-")
    key, copy = "big.csv", "big-copy.csv"
    part1 = b"Name,Age,City\n" + b"Ann,1,Oslo\n" * (5 * 1024 * 1024 // 11 + 1)
    part2 = b"Ben,2,Rome\n" * 3
    whole = part1 + part2
    total = len(whole)
    up = s3.create_multipart_upload(Bucket=bucket, Key=key, ContentType="text/csv")["UploadId"]
    etags = [s3.upload_part(Bucket=bucket, Key=key, UploadId=up, PartNumber=i, Body=b)["ETag"]
             for i, b in ((1, part1), (2, part2))]
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=up, MultipartUpload={
        "Parts": [{"PartNumber": i + 1, "ETag": e} for i, e in enumerate(etags)]})

    # Control: the source keeps its two-part framing.
    src = s3.head_object(Bucket=bucket, Key=key, PartNumber=1)
    got = (src.get("PartsCount"), src["ETag"].strip('"').endswith("-2"))
    assert got == (2, True), f"the source must be a two-part object with a -2 ETag; got {got!r}"

    copied = s3.copy_object(Bucket=bucket, Key=copy, CopySource={"Bucket": bucket, "Key": key})
    md5 = f'"{hashlib.md5(whole).hexdigest()}"'
    assert copied["CopyObjectResult"]["ETag"] == md5, (
        f"a copied SSE-S3 object's ETag is the MD5 of its bytes {md5}; got "
        f"{copied['CopyObjectResult']['ETag']!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=copy)["Body"].read()
    assert (len(body), hashlib.md5(body).hexdigest()) == (total, hashlib.md5(whole).hexdigest()), (
        f"the copy must hold the source's {total} bytes; got {len(body)} bytes"
    )

    err = _error(lambda: s3.get_object(Bucket=bucket, Key=copy, PartNumber=2))
    want = ("InvalidPartNumber", 416, "The requested partnumber is not satisfiable")
    assert err == want, f"PartNumber=2 on the single-part copy must be {want!r}; got {err!r}"
    one = s3.get_object(Bucket=bucket, Key=copy, PartNumber=1)
    got = (one["ContentLength"], one.get("ContentRange"), one["ETag"])
    assert got == (total, f"bytes 0-{total - 1}/{total}", md5), (
        f"PartNumber=1 on the copy must return the whole object as its only part; got {got!r}"
    )
    one["Body"].read()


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
