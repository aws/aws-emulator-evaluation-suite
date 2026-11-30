"""upload-part-content-md5-on-directory-bucket-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-part-content-md5-on-directory-bucket-rejected"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# S3 Express One Zone AZ IDs per Region (user guide, Regions and Availability Zones table).
_ZONES_BY_REGION = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-1": ("usw1-az1",),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "eu-central-1": ("euc1-az1", "euc1-az2"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
    "ap-northeast-2": ("apne2-az3",),
    "ap-southeast-1": ("apse1-az1",),
    "ap-southeast-2": ("apse2-az1",),
}

_KEY = "parts/md5-probe.bin"
_PART = b"integrity-checked part body\n" * 40


def _quiet(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_then_delete(s3, ctl, bucket):
    def go():
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                _quiet(lambda u=up: s3.abort_multipart_upload(
                    Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        ctl.delete_bucket(Bucket=bucket)

    return lambda: _quiet(go, "NoSuchBucket")


def _directory_bucket(ctx, s3, ctl):
    zones = _ZONES_BY_REGION.get(ctx.region)
    assert zones, f"region {ctx.region!r} has no documented S3 Express One Zone AZ IDs here"
    base = ctx.unique_name("sim2real-dbmd5")
    seen = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            seen.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_empty_then_delete(s3, ctl, name))
        return name
    raise AssertionError(f"every documented zone refused the directory bucket: {seen!r}")


def _general_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-gpmd5")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_empty_then_delete(s3, s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _open_upload(ctx, s3, bucket):
    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    assert isinstance(upload_id, str) and upload_id, (
        f"CreateMultipartUpload on {bucket!r} returned UploadId {upload_id!r}, want a non-empty string")
    ctx.on_cleanup(lambda: _quiet(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))
    return upload_id


def _part_numbers(s3, bucket, upload_id):
    return [p["PartNumber"] for p in
            s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id).get("Parts") or []]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A directory bucket refuses an UploadPart carrying Content-MD5 and stores no part, while the
    same correct digest is accepted by a general-purpose bucket and the part without it is stored.
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    digest = base64.b64encode(hashlib.md5(_PART).digest()).decode()

    general = _general_bucket(ctx, s3)
    general_upload = _open_upload(ctx, s3, general)
    gp_etag = s3.upload_part(Bucket=general, Key=_KEY, UploadId=general_upload, PartNumber=1,
                             Body=_PART, ContentMD5=digest).get("ETag")
    want_etag = f'"{hashlib.md5(_PART).hexdigest()}"'
    assert gp_etag == want_etag, (
        f"a general-purpose UploadPart returned ETag {gp_etag!r}, want the quoted MD5 {want_etag!r}")
    gp_parts = _part_numbers(s3, general, general_upload)
    assert gp_parts == [1], (
        f"a general-purpose bucket listed parts {gp_parts!r} after an UploadPart with a correct "
        "Content-MD5, want [1]")

    directory = _directory_bucket(ctx, s3, ctl)
    upload_id = _open_upload(ctx, s3, directory)
    try:
        accepted = s3.upload_part(Bucket=directory, Key=_KEY, UploadId=upload_id, PartNumber=1,
                                  Body=_PART, ContentMD5=digest)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        raise AssertionError(
            f"the directory bucket accepted Content-MD5 on UploadPart: ETag {accepted.get('ETag')!r}")
    assert (code, message) == ("NotImplemented", "This bucket does not support Content Md5 header."), (
        f"UploadPart with Content-MD5 raised {(code, message)!r}, want NotImplemented and its message")

    refused_parts = _part_numbers(s3, directory, upload_id)
    assert refused_parts == [], f"the refused UploadPart left parts {refused_parts!r} behind"

    s3.upload_part(Bucket=directory, Key=_KEY, UploadId=upload_id, PartNumber=1, Body=_PART)
    listing = s3.list_parts(Bucket=directory, Key=_KEY, UploadId=upload_id).get("Parts") or []
    stored = [(p["PartNumber"], p["Size"]) for p in listing]
    assert stored == [(1, len(_PART))], (
        f"the same part without Content-MD5 listed as {stored!r}, want {[(1, len(_PART))]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
