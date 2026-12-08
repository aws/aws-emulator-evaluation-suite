"""dictionary-package-encryption-options-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dictionary-package-encryption-options-rejected"
GROUP = "packages"
SERVICES = ["opensearch"]

_STOPWORDS = b"the\nand\nof\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises with the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _named(aos, name: str) -> list:
    resp = aos.describe_packages(Filters=[{"Name": "PackageName", "Value": [name]}])
    return resp["PackageDetailsList"]


def _drop_package(ctx, aos, package_id: str, name: str) -> None:
    """Delete the package and poll until a name-filtered DescribePackages is empty."""
    try:
        aos.delete_package(PackageID=package_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        if not _named(aos, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"package {name!r} still listed after its delete")
        time.sleep(2)


def _clear_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePackage refuses PackageEncryptionOptions on a TXT-DICTIONARY package and creates
    nothing, while the same request without that option imports the dictionary.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/custom-packages.html
    """
    aos = ctx.client("opensearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pkgenc-")
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    key = "stopwords.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_STOPWORDS)
    source = {"S3BucketName": bucket, "S3Key": key}

    refused_name = ctx.unique_name("sim2real-pkgenc-")
    code, message = _refusal(
        lambda: aos.create_package(
            PackageName=refused_name,
            PackageType="TXT-DICTIONARY",
            PackageSource=source,
            PackageEncryptionOptions={"EncryptionEnabled": False},
        )
    )
    expected = (
        "ValidationException",
        "Operation not allowed. Unsupported option [PackageEncryptionOptions] specified in the "
        "request.",
    )
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"
    leaked = _named(aos, refused_name)
    assert leaked == [], f"the refused CreatePackage still left a package: {leaked!r}"

    control_name = ctx.unique_name("sim2real-pkgenc-")
    made = aos.create_package(
        PackageName=control_name, PackageType="TXT-DICTIONARY", PackageSource=source
    )["PackageDetails"]
    control_id = made["PackageID"]
    ctx.on_cleanup(lambda pid=control_id, n=control_name: _drop_package(ctx, aos, pid, n))

    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    status = None
    while True:
        rows = _named(aos, control_name)
        status = rows[0]["PackageStatus"] if rows else None
        if status in {"AVAILABLE", "COPY_FAILED", "VALIDATION_FAILED"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the control package never settled; last status {status!r}")
        time.sleep(2)
    assert status == "AVAILABLE", f"the control dictionary import ended {status!r}"
    assert [r["PackageID"] for r in rows] == [control_id], (
        f"the control name lists ids {[r['PackageID'] for r in rows]!r}"
    )
    assert _named(aos, refused_name) == [], "the refused name appeared after the control import"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
