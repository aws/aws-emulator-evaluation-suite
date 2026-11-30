"""directory-bucket-lifecycle-and-filter-with-inverted-size-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-and-filter-with-inverted-size-bounds-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple[str, str]:
    """The error code and message ``fn`` fails with; raises if it succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _make_directory_bucket(ctx, control, ec2) -> str:
    """A directory bucket in the first available zone of the Region that hosts one."""
    zone_ids = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    stem = ctx.unique_name("sim2real-lcand-")
    tried = []
    for zone_id in zone_ids:
        bucket = f"{stem}--{zone_id}--x-s3"
        try:
            control.create_bucket(Bucket=bucket, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone_id},
                "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"}})
        except ClientError as exc:
            tried.append((zone_id, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_teardown(lambda b=bucket: control.delete_bucket(Bucket=b),
                                 "NoSuchBucket"))
        return bucket
    raise AssertionError(f"every zone refused a directory bucket: {tried!r}")


def _rule(rule_id: str, above: int, below: int) -> dict:
    return {"ID": rule_id, "Status": "Enabled", "Expiration": {"Days": 30},
            "Filter": {"And": {"Prefix": "reports/", "ObjectSizeGreaterThan": above,
                               "ObjectSizeLessThan": below}}}


def _stored(control, bucket: str) -> list:
    rules = control.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    return [(r["ID"], r["Filter"]) for r in rules]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket lifecycle filter ANDs a key prefix with ObjectSizeGreaterThan and
    ObjectSizeLessThan; an ObjectSizeLessThan below ObjectSizeGreaterThan is refused, keeping the
    stored rule.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-create-lc.html
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = _make_directory_bucket(ctx, control, ctx.client("ec2"))

    control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule("mid-sized-reports", 1024, 2048)]})
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket_lifecycle(Bucket=bucket),
                             "NoSuchBucket"))
    want = [("mid-sized-reports", {"And": {"Prefix": "reports/", "ObjectSizeGreaterThan": 1024,
                                           "ObjectSizeLessThan": 2048}})]
    first = _stored(control, bucket)
    assert first == want, f"the stored And filter reads back as {first!r}, expected {want!r}"

    got = _refused_with(lambda: control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule("inverted", 2048, 1024)]}))
    assert got == (
        "InvalidRequest", "'ObjectSizeLessThan' has to be a value greater than 'ObjectSizeGreaterThan'."
    ), (
        f"an And filter with ObjectSizeGreaterThan 2048 and ObjectSizeLessThan 1024 gave {got!r}"
    )

    after = _stored(control, bucket)
    assert after == want, f"after the refused put the stored rules are {after!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
