"""directory-bucket-complete-multipart-with-a-superseded-part-etag-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-complete-multipart-with-a-superseded-part-etag-rejected"
GROUP = "directory-multipart"
SERVICES = ["s3"]

# Zone IDs are physical and the same in every account; these host S3 Express One Zone.
_ZONE_IDS_BY_REGION = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_MIB = 1024 * 1024
_FIRST_DRAFT = b"1" * (5 * _MIB)  # a non-final part must be at least 5 MiB
_SECOND_DRAFT = b"2" * (5 * _MIB)
_TAIL = b"closing-part-bytes" * 64
_KEY = "uploads/assembled.bin"


def _bucket_api(ctx):
    """S3 client for bucket-level calls on a directory bucket, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _drain_and_drop(ctx, s3, bucket):
    """Abort open uploads, delete objects, then delete the bucket; a missing bucket is gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _bucket_api(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _new_directory_bucket(ctx, s3):
    zones = _ZONE_IDS_BY_REGION.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone IDs listed for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-mpe")
    failures = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            _bucket_api(ctx).create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            failures.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=bucket: _drain_and_drop(ctx, s3, b))
        return bucket
    raise AssertionError(f"no zone accepted a directory bucket: {failures!r}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a directory bucket each UploadPart answer carries an ETag naming that upload of the part:
    re-uploading part 1 replaces it, completing with the replaced ETag is refused, the current one succeeds.
    """
    s3 = ctx.client("s3")
    bucket = _new_directory_bucket(ctx, s3)

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]

    def _abort(uid=upload_id):
        try:
            s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=uid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
                raise

    ctx.on_cleanup(_abort)

    def _put(number, body):
        return s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumber=number, Body=body)["ETag"]

    first_etag = _put(1, _FIRST_DRAFT)
    second_etag = _put(1, _SECOND_DRAFT)
    tail_etag = _put(2, _TAIL)
    assert first_etag and second_etag and tail_etag, (
        f"UploadPart answered an empty ETag: {first_etag!r}, {second_etag!r}, {tail_etag!r}"
    )
    assert first_etag != second_etag, (
        f"two uploads of part 1 with different bytes answered the same ETag {first_etag!r}"
    )

    listed = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)["Parts"]
    seen = {p["PartNumber"]: (p["ETag"], p["Size"]) for p in listed}
    want = {1: (second_etag, len(_SECOND_DRAFT)), 2: (tail_etag, len(_TAIL))}
    assert seen == want, f"ListParts showed {seen!r}, expected the latest upload of each part {want!r}"

    stale = {"Parts": [{"PartNumber": 1, "ETag": first_etag}, {"PartNumber": 2, "ETag": tail_etag}]}
    got = _refusal(
        lambda: s3.complete_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload=stale)
    )
    expected = (
        "InvalidPart",
        "One or more of the specified parts could not be found. The part might not have been uploaded, "
        "or the specified entity tag might not have matched the part's entity tag.",
    )
    assert got == expected, f"completing with the replaced part-1 ETag answered {got!r}, expected {expected!r}"

    try:
        early = s3.head_object(Bucket=bucket, Key=_KEY)
    except ClientError as exc:
        early = exc.response["Error"]["Code"]
    assert early == "404", f"after the refused completion HeadObject answered {early!r}, expected a 404"
    still_open = [p["PartNumber"] for p in s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)["Parts"]]
    assert still_open == [1, 2], f"the refused completion changed the open upload's parts to {still_open!r}"

    current = {"Parts": [{"PartNumber": 1, "ETag": second_etag}, {"PartNumber": 2, "ETag": tail_etag}]}
    s3.complete_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id, MultipartUpload=current)
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert body == _SECOND_DRAFT + _TAIL, (
        f"the completed object is {len(body)} bytes starting {body[:4]!r}; expected the second draft of "
        f"part 1 then part 2 ({len(_SECOND_DRAFT) + len(_TAIL)} bytes starting b'2222')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
