"""directory-bucket-put-object-ignores-event-hold-headers."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'directory-bucket-put-object-ignores-event-hold-headers'
GROUP = 'object-lock'
SERVICES = ['s3']


def _answer_of(call) -> tuple:
    """The (code, message) S3 answers ``call`` with; a call that succeeds fails the check."""
    try:
        accepted = call()
    except ClientError as err:
        return err.response["Error"].get("Code"), err.response["Error"].get("Message")
    raise AssertionError(f"S3 accepted a request it should refuse: {accepted!r}")


def _tolerating(undo, *not_found: str):
    """Wrap ``undo`` so only its resource's not-found codes are swallowed."""
    def go() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] in not_found:
                return
            raise
    return go


def _drain(s3, bucket: str) -> None:
    """Remove each object in the directory bucket, page by page."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])


def _directory_bucket(ctx, regional, zonal) -> str:
    """A fresh single-zone directory bucket, its drain and delete registered on creation."""
    stem = ctx.unique_name("sim2real-dbeh").lower()
    region_zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    tried = []
    for zone_id in sorted(z["ZoneId"] for z in region_zones):
        name = f"{stem}--{zone_id}--x-s3"
        layout = {"Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                  "Location": {"Type": "AvailabilityZone", "Name": zone_id}}
        try:
            regional.create_bucket(Bucket=name, CreateBucketConfiguration=layout)
        except ClientError as err:
            tried.append((zone_id, err.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_tolerating(lambda n=name: regional.delete_bucket(Bucket=n), "NoSuchBucket"))
        ctx.on_cleanup(_tolerating(lambda n=name: _drain(zonal, n), "NoSuchBucket"))
        return name
    raise AssertionError(f"S3 refused a directory bucket in every zone of {ctx.region}: {tried!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A directory bucket stores PutObject uploads naming an event-hold duration in years, with or
    without the hold itself, carrying no lock state, so the held object deletes at once.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
    """
    regional = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    zonal = ctx.client("s3")
    bucket = _directory_bucket(ctx, regional, zonal)

    uploads = {
        "ledger/years-only.bin": ({"ObjectLockEventHoldDurationYears": 1}, b"duration only"),
        "ledger/held.bin": ({"ObjectLockEventHold": "ON", "ObjectLockEventHoldDurationYears": 1},
                            b"hold and duration"),
    }
    for key, (lock_args, payload) in uploads.items():
        zonal.put_object(Bucket=bucket, Key=key, Body=payload, **lock_args)
        head = zonal.head_object(Bucket=bucket, Key=key)
        lock_fields = sorted(k for k in head if k.startswith("ObjectLock"))
        assert lock_fields == [], f"{key!r} uploaded with {lock_args!r} carries {lock_fields!r}"
        stored = zonal.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert stored == payload, f"{key!r} reads back {stored!r}, not {payload!r}"

    keys = sorted(i["Key"] for i in zonal.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert keys == sorted(uploads), f"the directory bucket lists {keys!r}"

    zonal.delete_object(Bucket=bucket, Key="ledger/held.bin")
    probe = _answer_of(lambda: zonal.get_object(Bucket=bucket, Key="ledger/held.bin"))
    assert probe == ("NoSuchKey", "The specified key does not exist."), (
        f"reading the object uploaded with an event hold after its delete answered {probe!r}"
    )
    left = sorted(i["Key"] for i in zonal.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert left == ["ledger/years-only.bin"], f"after the delete the bucket lists {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
