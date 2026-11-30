"""s3-multipart-object-copied-by-copy-object-lists-the-plain-md5-etag."""

from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-multipart-object-copied-by-copy-object-lists-the-plain-md5-etag"
GROUP = "bucket-compare"
SERVICES = ["s3"]

_BODY = b"Hello world!!."
_SRC_KEY = "mydocuments/sample.txt"
_DST_KEY = "yourdocuments/sample.txt"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CopyObject of a one-part multipart object stores a single-part copy whose ETag is the plain MD5, not md5-of-md5s-1.

    Comparing buckets by ETag depends on this: a server-side copy rewrites the ETag while the bytes stay identical.
    """
    s3 = ctx.client("s3")
    src_bucket = _make_bucket(ctx, s3, "sim2real-mpc-src-")
    dst_bucket = _make_bucket(ctx, s3, "sim2real-mpc-dst-")
    plain = '"' + hashlib.md5(_BODY).hexdigest() + '"'
    composite = '"' + hashlib.md5(hashlib.md5(_BODY).digest()).hexdigest() + '-1"'

    up = s3.create_multipart_upload(Bucket=src_bucket, Key=_SRC_KEY)
    ctx.on_cleanup(_teardown(lambda: s3.abort_multipart_upload(
        Bucket=src_bucket, Key=_SRC_KEY, UploadId=up["UploadId"]), "NoSuchUpload", "NoSuchBucket"))
    part = s3.upload_part(Bucket=src_bucket, Key=_SRC_KEY, UploadId=up["UploadId"], PartNumber=1, Body=_BODY)
    done = s3.complete_multipart_upload(
        Bucket=src_bucket, Key=_SRC_KEY, UploadId=up["UploadId"],
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
    assert done["ETag"] == composite, (
        f"the source must be a multipart object with ETag {composite!r}; got {done['ETag']!r}"
    )

    res = s3.copy_object(Bucket=dst_bucket, Key=_DST_KEY,
                         CopySource={"Bucket": src_bucket, "Key": _SRC_KEY})
    assert res["CopyObjectResult"]["ETag"] == plain, (
        f"CopyObject writes a single-part object, so its ETag is the plain MD5 {plain!r}; "
        f"CopyObjectResult reports {res['CopyObjectResult']['ETag']!r}"
    )

    head = s3.head_object(Bucket=dst_bucket, Key=_DST_KEY)
    assert (head["ETag"], head["ContentLength"]) == (plain, len(_BODY)), (
        f"HeadObject on the copy must report ETag {plain!r} and {len(_BODY)} bytes; got "
        f"{head['ETag']!r} and {head['ContentLength']!r}"
    )
    listed = [(o["Key"], o["Size"], o["ETag"]) for o in _list_all(s3, dst_bucket)]
    assert listed == [(_DST_KEY, len(_BODY), plain)], (
        f"the destination must list the copy with the plain MD5 ETag; got {listed!r}"
    )
    source = [(o["Key"], o["Size"], o["ETag"]) for o in _list_all(s3, src_bucket)]
    assert source == [(_SRC_KEY, len(_BODY), composite)], (
        f"the source must keep its multipart ETag after the copy; got {source!r}"
    )
    got = s3.get_object(Bucket=dst_bucket, Key=_DST_KEY)["Body"].read()
    assert got == _BODY, f"the copy holds {got!r}, expected the source bytes {_BODY!r}"


def _list_all(s3, bucket: str) -> list[dict]:
    """Every ListObjectsV2 Contents entry, paginated."""
    out: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(page.get("Contents") or [])
    return out


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
