"""complete-multipart-part-entry-without-part-number-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-multipart-part-entry-without-part-number-rejected"
GROUP = "multipart-manifest"
SERVICES = ["s3"]

_NOT_SCHEMA_VALID = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _teardown(undo, *not_found: str):
    """Wrap ``undo`` so only the resource's own not-found codes are taken as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _expect_error(fn) -> tuple:
    """``(code, message, http status)`` that ``fn`` fails with; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error.get("Code"), error.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected S3 to refuse the request, it answered {answer!r}")


def _empty_and_remove(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads") or []:
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents") or []:
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for p in pages for o in p.get("Contents") or [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A part entry carrying the uploaded part's ETag but no PartNumber fails schema validation
    (MalformedXML): the key stays absent and the part stays listed until a numbered entry completes it.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpu-nonum-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_remove(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "exports/2024/summary.csv"
    content = b"region,units\nnorth,17\nsouth,23\n" * 32
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key, ContentType="text/csv")["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload), "NoSuchUpload"))
    part_etag = s3.upload_part(
        Bucket=bucket, Key=key, UploadId=upload, PartNumber=1, Body=content)["ETag"]

    seen = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload).get("Parts") or []
    assert [(p["PartNumber"], p["Size"]) for p in seen] == [(1, len(content))], (
        f"the uploaded part must be listed as part 1 of {len(content)} bytes; ListParts gave {seen!r}"
    )

    refused = _expect_error(lambda: s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload, MultipartUpload={"Parts": [{"ETag": part_etag}]}))
    assert refused == ("MalformedXML", _NOT_SCHEMA_VALID, 400), (
        f"a part entry with no PartNumber must be refused MalformedXML/400; got {refused!r}"
    )

    assert _keys(s3, bucket) == [], f"the refused completion must not create an object; listed {_keys(s3, bucket)!r}"
    after = s3.list_parts(Bucket=bucket, Key=key, UploadId=upload).get("Parts") or []
    assert [(p["PartNumber"], p["ETag"]) for p in after] == [(1, part_etag)], (
        f"part 1 must survive the refused completion unchanged; ListParts gave {after!r}"
    )

    done = s3.complete_multipart_upload(
        Bucket=bucket, Key=key, UploadId=upload,
        MultipartUpload={"Parts": [{"ETag": part_etag, "PartNumber": 1}]})
    assert done["Key"] == key, f"the numbered entry must complete {key!r}; the answer named {done.get('Key')!r}"
    obj = s3.get_object(Bucket=bucket, Key=key)
    data = obj["Body"].read()
    assert data == content, f"the object must equal the uploaded part; got {len(data)} bytes"
    assert obj["ContentType"] == "text/csv", (
        f"the completed object must keep the Content-Type set at initiation; got {obj['ContentType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
