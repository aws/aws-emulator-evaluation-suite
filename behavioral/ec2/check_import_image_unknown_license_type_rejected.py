"""import-image-unknown-license-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-image-unknown-license-type-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_DISK_KEY = "vm/disk.raw"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"ImportImage was expected to be refused but started {answer!r}")


def _quiet_delete(undo, *not_found):
    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ImportImage checks LicenseType before its role: AWS and BYOL pass on to the role check in
    upper, lower or mixed case, while any other value fails InvalidParameter naming it upper-cased.

    Reference: https://docs.aws.amazon.com/vm-import/latest/userguide/licensing-specify-option.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    marker = ctx.unique_name("sim2real-vmlic-")
    bucket = marker.lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_quiet_delete(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": marker}]})
    s3.put_object(Bucket=bucket, Key=_DISK_KEY, Body=b"\0" * 65536)
    ctx.on_cleanup(_quiet_delete(lambda: s3.delete_object(Bucket=bucket, Key=_DISK_KEY), "NoSuchBucket"))

    # A role name this run never creates: every request stops at a synchronous refusal.
    role = ctx.unique_name("sim2real-vmlic-absent-")
    disks = [{"Format": "RAW", "UserBucket": {"S3Bucket": bucket, "S3Key": _DISK_KEY}}]

    def attempt(license_type):
        return _refusal(lambda: ec2.import_image(
            LicenseType=license_type, DiskContainers=disks, RoleName=role,
        ))

    role_refusal = (
        "InvalidParameter",
        f"The service role {role} provided does not exist or does not have sufficient permissions.",
    )
    for legal in ("AWS", "aws", "BYOL", "byol", "Byol"):
        got = attempt(legal)
        assert got == role_refusal, (
            f"LicenseType {legal!r} answered {got!r}; a valid license type reaches the role check "
            f"{role_refusal!r}"
        )

    bogus = "Retail"
    got = attempt(bogus)
    want = ("InvalidParameter", f"Parameter license-type ({bogus.upper()}) has an invalid format.")
    assert got == want, f"LicenseType {bogus!r} answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
