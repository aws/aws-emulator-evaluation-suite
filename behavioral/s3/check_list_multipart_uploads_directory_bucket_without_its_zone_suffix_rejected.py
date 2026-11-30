"""list-multipart-uploads-directory-bucket-without-its-zone-suffix-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-directory-bucket-without-its-zone-suffix-rejected"
GROUP = "directory-bucket"
SERVICES = ["s3"]

# Zone ids offering S3 Express One Zone, by Region.
_EXPRESS_ZONES = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}
_KEY = "staging/part-set.bin"


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _remove_directory_bucket(data, control, bucket):
    """Abort open uploads, delete objects, then the bucket; a bucket already gone is fine."""
    try:
        for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                data.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                data.delete_object(Bucket=bucket, Key=obj["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _open_uploads(data, bucket):
    keys = []
    for page in data.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
        keys.extend((u["Key"], u["UploadId"]) for u in page.get("Uploads", []))
    return keys


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListMultipartUploads names a directory bucket only by its full base--zone-id--x-s3 name: the
    base name alone answers NoSuchBucket, while the full name lists the bucket's open upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html
    """
    zones = _EXPRESS_ZONES.get(ctx.region)
    assert zones, f"no S3 Express One Zone zone ids are listed for Region {ctx.region!r}"
    data = ctx.client("s3")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    base = ctx.unique_name("sim2real-lmpz-")
    bucket, refusals = None, []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refusals.append((zone, exc.response["Error"].get("Code")))
            continue
        bucket = name
        ctx.on_cleanup(lambda b=name: _remove_directory_bucket(data, control, b))
        break
    assert bucket, f"no directory bucket could be created; refusals by zone: {refusals!r}"

    upload_id = data.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    ctx.on_cleanup(lambda: data.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id))

    listed = _open_uploads(data, bucket)
    assert listed == [(_KEY, upload_id)], f"the full name listed {len(listed)} upload(s): {listed!r}"

    got = _refusal(lambda: data.list_multipart_uploads(Bucket=base))
    expected = ("NoSuchBucket", "The specified bucket does not exist")
    assert got == expected, f"the base name without its zone suffix was answered {got!r}, expected {expected!r}"

    again = _open_uploads(data, bucket)
    assert again == [(_KEY, upload_id)], f"after the refused list the full name listed {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
