"""directory-bucket-acl-and-object-writer-ownership-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-acl-and-object-writer-ownership-rejected"
GROUP = "directory-bucket"
SERVICES = ["s3"]


def _gone(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _refusal(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _empty_directory_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])


def _make_directory_bucket(ctx, ctl, s3) -> str:
    """A directory bucket in the first zone of the Region that accepts one."""
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}],
    )["AvailabilityZones"]
    zone_ids = sorted(z["ZoneId"] for z in zones)
    assert zone_ids, "the Region reported no available zone to place a directory bucket in"
    stem = ctx.unique_name("sim2real-dbacl-")
    refusals = []
    for zone_id in zone_ids:
        bucket = f"{stem}--{zone_id}--x-s3"
        try:
            ctl.create_bucket(Bucket=bucket, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            refusals.append(f"{zone_id}: {exc.response['Error']['Code']}")
            continue
        ctx.on_cleanup(lambda b=bucket: _gone(lambda: ctl.delete_bucket(Bucket=b), "NoSuchBucket"))
        ctx.on_cleanup(lambda b=bucket: _gone(lambda: _empty_directory_bucket(s3, b), "NoSuchBucket"))
        return bucket
    raise AssertionError(f"no zone accepted a directory bucket: {refusals!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket refuses a bucket ACL and refuses ObjectWriter ownership, so ACLs stay off,
    while a general purpose bucket takes the same canned ACL and the directory bucket keeps serving.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-security-best-practices.html
    """
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    s3 = ctx.client("s3")

    plain = ctx.unique_name("sim2real-gpacl-")
    create = {"Bucket": plain}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _gone(lambda: s3.delete_bucket(Bucket=plain), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=plain, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Positive control: a general purpose bucket turns ACLs on, then takes the canned private ACL.
    s3.put_bucket_ownership_controls(
        Bucket=plain, OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]})
    owned = s3.get_bucket_ownership_controls(Bucket=plain)["OwnershipControls"]["Rules"]
    assert owned == [{"ObjectOwnership": "ObjectWriter"}], f"general purpose ownership {owned!r}"
    s3.put_bucket_acl(Bucket=plain, ACL="private")
    grants = s3.get_bucket_acl(Bucket=plain)["Grants"]
    assert [g["Permission"] for g in grants] == ["FULL_CONTROL"], (
        f"general purpose bucket grants after a private ACL: {grants!r}"
    )

    directory = _make_directory_bucket(ctx, ctl, s3)

    unsupported = "The information you provided implies functionality that is not implemented."
    code, message = _refusal(lambda: ctl.put_bucket_acl(Bucket=directory, ACL="private"))
    assert code == "NotImplemented", f"PutBucketAcl on a directory bucket answered {code!r}"
    assert message == unsupported, f"PutBucketAcl on a directory bucket said {message!r}"

    code, message = _refusal(lambda: ctl.put_bucket_ownership_controls(
        Bucket=directory,
        OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]},
    ))
    assert code == "NotImplemented", (
        f"PutBucketOwnershipControls ObjectWriter on a directory bucket answered {code!r}"
    )
    assert message == unsupported, (
        f"PutBucketOwnershipControls ObjectWriter on a directory bucket said {message!r}"
    )

    # The refused calls left the directory bucket working: an object written now reads back.
    body = f"{CHECK} payload".encode()
    s3.put_object(Bucket=directory, Key="probe.txt", Body=body)
    got = s3.get_object(Bucket=directory, Key="probe.txt")["Body"].read()
    assert got == body, f"directory bucket object read back {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
