"""directory-bucket-lists-prefix-of-in-progress-multipart-upload."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lists-prefix-of-in-progress-multipart-upload"
GROUP = "listing"
SERVICES = ["s3"]

# A directory bucket is placed in one Availability Zone, named by its AZ ID; these are the zone IDs
# that serve directory buckets in each Region, so the literals are Region data, not a pinned Region.
_ZONE_IDS = {
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
}

_PENDING_KEY = "uploads-pending/archive.bin"
_DONE_KEY = "uploads-done/archive.bin"


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _listing(s3, bucket: str) -> tuple[list, list]:
    """(common prefixes, keys) of a delimited listing of the whole bucket, every page."""
    prefixes, keys = [], []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Delimiter="/"):
        prefixes += [p["Prefix"] for p in page.get("CommonPrefixes", [])]
        keys += [o["Key"] for o in page.get("Contents", [])]
    return sorted(prefixes), sorted(keys)


def _empty_and_delete(s3, control, bucket: str) -> None:
    """Abort uploads, delete objects, then the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _directory_bucket(ctx, s3, control) -> str:
    stem = ctx.unique_name("sim2real-mpl-").lower().rstrip("-")
    refused = []
    for zone in _ZONE_IDS.get(ctx.region, ()):
        name = f"{stem}--{zone}--x-s3"
        try:
            control.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
                },
            )
        except ClientError as exc:
            refused.append(f"{zone}: {exc.response['Error']['Code']}")
            continue
        ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, control, b))
        return name
    raise AssertionError(f"no zone in {ctx.region} accepted a directory bucket: {refused!r}")


def _general_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-mpl-gp-").lower()
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _settle(read, want, budget_s: float):
    """Poll ``read()`` until it equals ``want``; raise with the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read settled on {got!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A directory bucket's delimited ListObjectsV2 shows the prefix of an in-progress multipart upload
    and drops it once aborted, while a general purpose bucket never lists an upload-only prefix.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")
    zonal = _directory_bucket(ctx, s3, control)
    general = _general_bucket(ctx, s3)

    uploads = {}
    for bucket in (zonal, general):
        s3.put_object(Bucket=bucket, Key=_DONE_KEY, Body=b"completed object")
        up = s3.create_multipart_upload(Bucket=bucket, Key=_PENDING_KEY)
        uploads[bucket] = up["UploadId"]
        ctx.on_cleanup(lambda b=bucket, u=up["UploadId"]: _abort(s3, b, u))
        listed = [u["Key"] for p in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket)
                  for u in p.get("Uploads", []) if u["UploadId"] == up["UploadId"]]
        assert listed == [_PENDING_KEY], f"ListMultipartUploads showed {listed!r} for the new upload"

    budget = max(15.0, min(60.0, _time_left(ctx) / 4))
    zonal_view = _settle(lambda: _listing(s3, zonal), (["uploads-done/", "uploads-pending/"], []), budget)
    assert zonal_view[1] == [], f"the directory bucket listed keys {zonal_view[1]!r} at the top level"

    general_view = _settle(lambda: _listing(s3, general), (["uploads-done/"], []), budget)
    assert "uploads-pending/" not in general_view[0], (
        f"the general purpose bucket listed an upload-only prefix: {general_view[0]!r}"
    )

    pending = s3.list_objects_v2(Bucket=zonal, Prefix="uploads-pending/")
    assert pending.get("KeyCount") == 0 and not pending.get("Contents"), (
        f"the in-progress upload's key was listed as an object: {pending.get('Contents')!r}"
    )

    s3.abort_multipart_upload(Bucket=zonal, Key=_PENDING_KEY, UploadId=uploads[zonal])
    _settle(lambda: _listing(s3, zonal), (["uploads-done/"], []), budget)


def _abort(s3, bucket: str, upload_id: str) -> None:
    try:
        s3.abort_multipart_upload(Bucket=bucket, Key=_PENDING_KEY, UploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchUpload", "NoSuchBucket"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
