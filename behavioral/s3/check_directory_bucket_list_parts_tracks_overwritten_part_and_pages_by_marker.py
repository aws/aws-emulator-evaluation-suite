"""directory-bucket-list-parts-tracks-overwritten-part-and-pages-by-marker."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-list-parts-tracks-overwritten-part-and-pages-by-marker"
GROUP = "directory-bucket-multipart"
SERVICES = ["s3"]

# Availability Zone IDs that host S3 Express One Zone, from the user guide's Regions table.
# AZ IDs name the same physical zone in every account.
_EXPRESS_ZONE_IDS = {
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

_KEY = "assembled/object.bin"
_FIRST = bytes((n * 31 + 7) % 256 for n in range(5 * 1024 * 1024))  # a non-final part's minimum
_SECOND_OLD = b"superseded-tail:" * 64
_SECOND_NEW = b"replacement-tail:" * 90


def _gone_ok(fn, *codes):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _drain_and_drop(s3, ctl, bucket):
    """Abort open uploads, delete every object, then delete the bucket itself."""
    def drop():
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads") or []:
                _gone_ok(lambda u=up: s3.abort_multipart_upload(
                    Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"]), "NoSuchUpload")
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        ctl.delete_bucket(Bucket=bucket)

    return lambda: _gone_ok(drop, "NoSuchBucket")


def _new_directory_bucket(ctx, s3, ctl):
    """Create a directory bucket in the first documented S3 Express zone that accepts one."""
    zones = _EXPRESS_ZONE_IDS.get(ctx.region)
    assert zones, f"no S3 Express One Zone AZ IDs are documented here for region {ctx.region!r}"
    stem = ctx.unique_name("sim2real-dbparts")
    refusals = []
    for zone in zones:
        bucket = f"{stem}--{zone}--x-s3"
        try:
            ctl.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refusals.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_drain_and_drop(s3, ctl, bucket))
        return bucket
    raise AssertionError(f"no documented zone accepted a directory bucket: {refusals!r}")


def _quoted_etag(resp, what):
    etag = resp.get("ETag")
    assert isinstance(etag, str) and re.fullmatch(r'"[0-9a-f]{32}"', etag), (
        f"{what} returned ETag {etag!r}, want 32 lowercase hex digits in double quotes")
    return etag


def _numbers_sizes_etags(listing):
    return [(p["PartNumber"], p["Size"], p["ETag"]) for p in listing.get("Parts") or []]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a directory bucket ListParts reports the latest bytes sent for a re-uploaded part number,
    pages by part-number marker, and the completed object holds exactly the parts it listed.
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = _new_directory_bucket(ctx, s3, ctl)

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]
    assert isinstance(upload_id, str) and upload_id, (
        f"CreateMultipartUpload returned UploadId {upload_id!r}, want a non-empty string")
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id),
        "NoSuchUpload", "NoSuchBucket"))

    etag1 = _quoted_etag(s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id,
                                        PartNumber=1, Body=_FIRST), "UploadPart 1")
    old2 = _quoted_etag(s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id,
                                       PartNumber=2, Body=_SECOND_OLD), "the first UploadPart 2")
    new2 = _quoted_etag(s3.upload_part(Bucket=bucket, Key=_KEY, UploadId=upload_id,
                                       PartNumber=2, Body=_SECOND_NEW), "the second UploadPart 2")
    assert old2 != new2, f"two different bodies for part 2 returned the same ETag {new2!r}"

    listing = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    want = [(1, len(_FIRST), etag1), (2, len(_SECOND_NEW), new2)]
    got = _numbers_sizes_etags(listing)
    assert got == want, f"ListParts parts were {got!r}, want the latest upload per number {want!r}"
    assert listing.get("StorageClass") == "EXPRESS_ONEZONE", (
        f"ListParts StorageClass was {listing.get('StorageClass')!r}, want 'EXPRESS_ONEZONE'")
    assert listing.get("IsTruncated") is False, (
        f"a two-part listing reported IsTruncated={listing.get('IsTruncated')!r}")

    page1 = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id, MaxParts=1)
    assert _numbers_sizes_etags(page1) == want[:1], (
        f"MaxParts=1 returned {_numbers_sizes_etags(page1)!r}, want {want[:1]!r}")
    assert page1.get("IsTruncated") is True, (
        f"MaxParts=1 over two parts reported IsTruncated={page1.get('IsTruncated')!r}")
    marker = page1.get("NextPartNumberMarker")
    assert str(marker) == "1", f"NextPartNumberMarker after one part was {marker!r}, want 1"

    page2 = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id, PartNumberMarker=marker)
    assert _numbers_sizes_etags(page2) == want[1:], (
        f"the page after marker {marker!r} returned {_numbers_sizes_etags(page2)!r}, want {want[1:]!r}")
    assert page2.get("IsTruncated") is False, (
        f"the final page reported IsTruncated={page2.get('IsTruncated')!r}")

    s3.complete_multipart_upload(
        Bucket=bucket, Key=_KEY, UploadId=upload_id,
        MultipartUpload={"Parts": [{"PartNumber": n, "ETag": e} for n, _, e in want]},
    )
    body = s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read()
    assert len(body) == len(_FIRST) + len(_SECOND_NEW), (
        f"completed object is {len(body)} bytes, want {len(_FIRST) + len(_SECOND_NEW)}")
    assert body == _FIRST + _SECOND_NEW, (
        "completed object is not part 1 followed by the replacement part 2 "
        f"(tail {body[-24:]!r})")

    try:
        after = s3.list_parts(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    except ClientError as exc:
        err = exc.response["Error"]
        got_err = (err.get("Code"), err.get("Message"))
    else:
        raise AssertionError(f"ListParts on a completed upload still answered: {after.get('Parts')!r}")
    want_err = (
        "NoSuchUpload",
        "The specified multipart upload does not exist. The upload ID might be invalid, "
        "or the multipart upload might have been aborted or completed.",
    )
    assert got_err == want_err, f"ListParts after completion raised {got_err!r}, want {want_err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
