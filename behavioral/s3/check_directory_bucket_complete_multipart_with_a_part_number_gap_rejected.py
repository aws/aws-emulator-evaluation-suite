"""directory-bucket-complete-multipart-with-a-part-number-gap-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-complete-multipart-with-a-part-number-gap-rejected"
GROUP = "directory-multipart"
SERVICES = ["s3"]

# Physical zone IDs (identical across accounts) that offer S3 Express One Zone.
_EXPRESS_ZONES = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_LEAD = b"L" * (5 * 1024 * 1024)  # every part but the last is at least 5 MiB
_MIDDLE = b"M" * (5 * 1024 * 1024)
_LAST = b"end-of-object;" * 40
_OBJ = "gapped/object.bin"


def _admin(ctx):
    """Client for bucket-level directory bucket calls, sent without an S3 Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _remove_bucket(ctx, s3, bucket):
    """Abort uploads, delete every object, delete the bucket; NoSuchBucket means already gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _admin(ctx).delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx, s3):
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"region {ctx.region!r} has no S3 Express zone IDs in this check"
    stem = ctx.unique_name("sim2real-gap")
    refused = []
    for zone in zones:
        name = f"{stem}--{zone}--x-s3"
        try:
            _admin(ctx).create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(lambda b=name: _remove_bucket(ctx, s3, b))
        return name
    raise AssertionError(f"every zone refused the directory bucket: {refused!r}")


def _general_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-gap-gp")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _remove_bucket(ctx, s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _start_upload(ctx, s3, bucket):
    uid = s3.create_multipart_upload(Bucket=bucket, Key=_OBJ)["UploadId"]

    def _abort(u=uid):
        try:
            s3.abort_multipart_upload(Bucket=bucket, Key=_OBJ, UploadId=u)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
                raise

    ctx.on_cleanup(_abort)
    return uid


def _part(s3, bucket, uid, number, data):
    etag = s3.upload_part(Bucket=bucket, Key=_OBJ, UploadId=uid, PartNumber=number, Body=data)["ETag"]
    return {"PartNumber": number, "ETag": etag}


def _refused(fn):
    """(code, message) from the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket completes a multipart upload only from consecutive part numbers starting at 1:
    parts 1 and 3 are refused there yet accepted by a general-purpose bucket, and 1, 2, 3 then complete.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompletedPart.html
    """
    s3 = ctx.client("s3")

    twin = _general_bucket(ctx, s3)
    twin_uid = _start_upload(ctx, s3, twin)
    twin_parts = [_part(s3, twin, twin_uid, 1, _LEAD), _part(s3, twin, twin_uid, 3, _LAST)]
    s3.complete_multipart_upload(Bucket=twin, Key=_OBJ, UploadId=twin_uid, MultipartUpload={"Parts": twin_parts})
    twin_body = s3.get_object(Bucket=twin, Key=_OBJ)["Body"].read()
    assert twin_body == _LEAD + _LAST, (
        f"the general-purpose bucket assembled {len(twin_body)} bytes from parts 1 and 3, "
        f"expected {len(_LEAD) + len(_LAST)}"
    )

    bucket = _directory_bucket(ctx, s3)
    uid = _start_upload(ctx, s3, bucket)
    one = _part(s3, bucket, uid, 1, _LEAD)
    three = _part(s3, bucket, uid, 3, _LAST)

    got = _refused(
        lambda: s3.complete_multipart_upload(
            Bucket=bucket, Key=_OBJ, UploadId=uid, MultipartUpload={"Parts": [one, three]}
        )
    )
    expected = (
        "InvalidPartOrder",
        "The list of parts was not in ascending order or did not have consecutive part numbers. "
        "The parts list must be specified in order by part number, and must not have any gaps.",
    )
    assert got == expected, f"completing parts 1 and 3 on a directory bucket answered {got!r}, expected {expected!r}"

    try:
        state = s3.head_object(Bucket=bucket, Key=_OBJ)
    except ClientError as exc:
        state = exc.response["Error"]["Code"]
    assert state == "404", f"HeadObject after the refused completion answered {state!r}, expected a 404"

    two = _part(s3, bucket, uid, 2, _MIDDLE)
    s3.complete_multipart_upload(
        Bucket=bucket, Key=_OBJ, UploadId=uid, MultipartUpload={"Parts": [one, two, three]}
    )
    body = s3.get_object(Bucket=bucket, Key=_OBJ)["Body"].read()
    assert body == _LEAD + _MIDDLE + _LAST, (
        f"the directory bucket assembled {len(body)} bytes from parts 1-3, "
        f"expected {len(_LEAD) + len(_MIDDLE) + len(_LAST)} in part order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
