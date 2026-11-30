"""upload-part-copy-leaves-the-completed-object-without-source-annotations."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-copy-leaves-the-completed-object-without-source-annotations"
GROUP = "object_annotations"
SERVICES = ["s3"]

_SOURCE = "inbound/scan.bin"
_BODY = b"scanned-page-" * 64


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        for up in page.get("Uploads", []):
            s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _annotation_payloads(s3, bucket: str, key: str) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    kwargs = {"Bucket": bucket, "Key": key}
    while True:
        page = s3.list_object_annotations(**kwargs)
        for entry in page.get("Annotations", []):
            name = entry["AnnotationName"]
            got = s3.get_object_annotation(Bucket=bucket, Key=key, AnnotationName=name)
            found[name] = got["AnnotationPayload"].read()
        token = page.get("NextContinuationToken")
        if not token:
            return found
        kwargs["ContinuationToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object assembled by UploadPartCopy from an annotated source carries none of its
    annotations, though its bytes match; a CopyObject of the same source keeps them.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-annmpc-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(Bucket=bucket, Key=_SOURCE, Body=_BODY)
    s3.put_object_annotation(
        Bucket=bucket, Key=_SOURCE, AnnotationName="classification",
        AnnotationPayload=b"internal",
    )

    # Control: a single-request copy carries the annotation over.
    single = "copies/single.bin"
    s3.copy_object(Bucket=bucket, Key=single, CopySource={"Bucket": bucket, "Key": _SOURCE})
    carried = _annotation_payloads(s3, bucket, single)
    assert carried == {"classification": b"internal"}, (
        f"CopyObject of the annotated source produced annotations {carried!r}"
    )

    assembled = "copies/assembled.bin"
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=assembled)["UploadId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=assembled, UploadId=upload_id),
        "NoSuchUpload",
    ))
    part = s3.upload_part_copy(
        Bucket=bucket, Key=assembled, UploadId=upload_id, PartNumber=1,
        CopySource={"Bucket": bucket, "Key": _SOURCE},
    )
    s3.complete_multipart_upload(
        Bucket=bucket, Key=assembled, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["CopyPartResult"]["ETag"]}]},
    )

    body = s3.get_object(Bucket=bucket, Key=assembled)["Body"].read()
    assert body == _BODY, f"the assembled object holds {len(body)} bytes, not the source's"
    dropped = _annotation_payloads(s3, bucket, assembled)
    assert dropped == {}, f"the object assembled from a part copy carries annotations {dropped!r}"
    source = _annotation_payloads(s3, bucket, _SOURCE)
    assert source == {"classification": b"internal"}, (
        f"the source's own annotations changed to {source!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
