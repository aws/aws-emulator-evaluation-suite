"""directory-bucket-put-object-legal-hold-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'directory-bucket-put-object-legal-hold-rejected'
GROUP = 'object-lock'
SERVICES = ['s3']


def _refused(call) -> tuple:
    """Return (code, message) of the ClientError ``call`` raises; raise if it is accepted."""
    try:
        answer = call()
    except ClientError as err:
        body = err.response.get("Error", {})
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo``; only the named not-found codes count as already done."""
    def cleanup() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise
    return cleanup


def _empty(s3, bucket: str) -> None:
    """Delete every object the directory bucket lists."""
    token = None
    while True:
        page = s3.list_objects_v2(Bucket=bucket, **({"ContinuationToken": token} if token else {}))
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        token = page.get("NextContinuationToken")
        if not token:
            return


def _make_zonal_bucket(ctx, regional, data):
    """Create a directory bucket in one of the Region's zone IDs and register its removal."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    base = ctx.unique_name("sim2real-dblh").lower()
    refusals = {}
    for zone_id in sorted(z["ZoneId"] for z in zones):
        bucket = f"{base}--{zone_id}--x-s3"
        try:
            regional.create_bucket(Bucket=bucket, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"}})
        except ClientError as err:
            refusals[zone_id] = err.response["Error"]["Code"]
            continue
        ctx.on_cleanup(_gone_ok(lambda b=bucket: regional.delete_bucket(Bucket=b), "NoSuchBucket"))
        ctx.on_cleanup(_gone_ok(lambda b=bucket: _empty(data, b), "NoSuchBucket"))
        return bucket
    raise AssertionError(f"no zone ID in {ctx.region} took a directory bucket: {refusals!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject carrying x-amz-object-lock-legal-hold is refused by a directory bucket, which has no
    Object Lock, and stores nothing; the same upload without the header lands with no hold.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-differences.html
    """
    regional = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _make_zonal_bucket(ctx, regional, data)

    plain = "records/plain.txt"
    data.put_object(Bucket=bucket, Key=plain, Body=b"no hold requested")
    stored = data.get_object(Bucket=bucket, Key=plain)
    assert stored["Body"].read() == b"no hold requested", "the control upload read back changed"
    assert "ObjectLockLegalHoldStatus" not in stored, (
        f"the control object reports a legal hold {stored.get('ObjectLockLegalHoldStatus')!r}"
    )

    held = "records/held.txt"
    code, message = _refused(lambda: data.put_object(
        Bucket=bucket, Key=held, Body=b"hold requested", ObjectLockLegalHoldStatus="ON"))
    assert (code, message) == ("NotImplemented", "This bucket does not support Object Locks."), (
        f"the legal-hold upload was refused with {(code, message)!r}"
    )

    missing = _refused(lambda: data.head_object(Bucket=bucket, Key=held))
    assert missing[0] == "404", f"HeadObject on the refused key answered {missing!r}"
    listed = sorted(o["Key"] for o in data.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert listed == [plain], f"after the refused upload the bucket lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
