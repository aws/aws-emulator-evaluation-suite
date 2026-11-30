"""directory-bucket-name-zone-mismatch-rejected."""
from __future__ import annotations

import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-name-zone-mismatch-rejected"
GROUP = "directory-buckets"
SERVICES = ["s3"]

_MIB = 1024 * 1024

# Availability Zone IDs per Region that serve directory buckets (S3 User Guide endpoints table).
_AZ_IDS = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}


def _gone_ok(undo, *missing):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _layout(zone):
    return {
        "Location": {"Type": "AvailabilityZone", "Name": zone},
        "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


def _head(ctl, bucket):
    """HTTP status HeadBucket answers for ``bucket``; a refusal carries no body, so no code."""
    try:
        out = ctl.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]
    return out["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A directory bucket name must end in --<zone-id>--x-s3 naming the zone it is created in: a
    name carrying another zone is refused, while the matching name takes a multipart upload.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateMultipartUpload.html
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    zones = _AZ_IDS.get(ctx.region)
    assert zones and len(zones) >= 2, (
        f"need two directory-bucket zones in {ctx.region!r}: {zones!r}"
    )
    base = ctx.unique_name("sim2real-dnz-")

    # The legal neighbour: the name's zone segment matches its Location.
    bucket, zone, refused = None, None, []
    for candidate in zones:
        name = f"{base}--{candidate}--x-s3"
        try:
            ctl.create_bucket(Bucket=name, CreateBucketConfiguration=_layout(candidate))
        except ClientError as exc:
            refused.append((candidate, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_gone_ok(lambda b=name: ctl.delete_bucket(Bucket=b), "NoSuchBucket"))
        bucket, zone = name, candidate
        break
    assert bucket, f"no zone accepted a directory bucket: {refused!r}"

    # The same request whose name names a different zone than its Location.
    other = next(z for z in zones if z != zone)
    wrong = f"{ctx.unique_name('sim2real-dnz-')}--{other}--x-s3"
    try:
        accepted = ctl.create_bucket(Bucket=wrong, CreateBucketConfiguration=_layout(zone))
    except ClientError as exc:
        got = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(_gone_ok(lambda: ctl.delete_bucket(Bucket=wrong), "NoSuchBucket"))
        raise AssertionError(f"a name naming zone {other} was created in {zone}: {accepted!r}")
    assert got == ("InvalidRequest", "Invalid Name value for Location configuration."), (
        f"the zone-mismatched name gave {got!r}"
    )
    # The same read tells a created bucket from the refused name.
    present, absent = _head(ctl, bucket), _head(ctl, wrong)
    assert present == 200, f"HeadBucket on the created bucket gave {present!r}"
    assert absent == 404, f"HeadBucket on the refused name gave {absent!r}"

    # The well-formed name serves a two-part multipart upload byte for byte.
    key = "parts/assembled.bin"
    first = bytes(range(256)) * (5 * _MIB // 256)
    second = b"tail-of-the-object\n" * 64
    upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
    ctx.on_cleanup(_gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=key, UploadId=upload), "NoSuchUpload"
    ))
    etags = [
        s3.upload_part(Bucket=bucket, Key=key, UploadId=upload, PartNumber=n, Body=body)["ETag"]
        for n, body in ((1, first), (2, second))
    ]
    s3.complete_multipart_upload(Bucket=bucket, Key=key, UploadId=upload, MultipartUpload={
        "Parts": [{"PartNumber": n, "ETag": e} for n, e in zip((1, 2), etags)],
    })
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    want = hashlib.sha256(first + second).hexdigest()
    assert (len(body), hashlib.sha256(body).hexdigest()) == (len(first) + len(second), want), (
        f"the assembled object is {len(body)} bytes, expected {len(first) + len(second)}"
    )
    pending = s3.list_multipart_uploads(Bucket=bucket).get("Uploads", [])
    assert [u["UploadId"] for u in pending if u["Key"] == key] == [], (
        f"the completed upload is still listed as in progress: {pending!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
