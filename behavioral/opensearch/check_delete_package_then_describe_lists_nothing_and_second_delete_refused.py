"""delete-package-then-describe-lists-nothing-and-second-delete-refused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-package-then-describe-lists-nothing-and-second-delete-refused"
GROUP = "package"
SERVICES = ["opensearch"]

_GONE = ("ValidationException", "Package not found.")


def _delete_package(aos, package_id: str) -> None:
    """DeletePackage; AWS answers a missing package with ValidationException 'Package not found.'."""
    try:
        aos.delete_package(PackageID=package_id)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == _GONE:
            return
        raise


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _by_id(aos, package_id: str):
    return aos.describe_packages(Filters=[{"Name": "PackageID", "Value": [package_id]}])


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (min(cap, left - 60) if left is not None else cap)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeletePackage removes a package, DescribePackages filtered on its id lists nothing,
    and a second DeletePackage of that id is refused with ValidationException.
    """
    aos = ctx.client("opensearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-pkgdel-")[:63].rstrip("-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "synonyms.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"car,automobile\nhappy,glad\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket")
    )

    package_name = ctx.unique_name("sim2real-pkd-")[:28].rstrip("-")
    created = aos.create_package(
        PackageName=package_name,
        PackageType="TXT-DICTIONARY",
        PackageSource={"S3BucketName": bucket, "S3Key": key},
    )["PackageDetails"]
    package_id = created["PackageID"]
    ctx.on_cleanup(lambda p=package_id: _delete_package(aos, p))
    assert re.fullmatch(r"F[0-9]+", package_id), f"PackageID has an unexpected shape: {package_id!r}"

    # Positive control: the live package is described by the same filter.
    deadline = _deadline(ctx, 300.0)
    found = _by_id(aos, package_id)["PackageDetailsList"]
    while (not found or found[0].get("PackageStatus") != "AVAILABLE") and time.monotonic() < deadline:
        time.sleep(2)
        found = _by_id(aos, package_id)["PackageDetailsList"]
    assert [p["PackageID"] for p in found] == [package_id], f"filtered describe returned {found!r}"
    assert found[0]["PackageName"] == package_name, f"described name {found[0]['PackageName']!r}"
    assert found[0]["PackageStatus"] == "AVAILABLE", f"package settled at {found[0]['PackageStatus']!r}"

    aos.delete_package(PackageID=package_id)

    # Deletion completes asynchronously; poll until the filtered describe lists nothing.
    deadline = _deadline(ctx, 300.0)
    listed = _by_id(aos, package_id)["PackageDetailsList"]
    while listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _by_id(aos, package_id)["PackageDetailsList"]
    assert listed == [], f"the deleted package is still described: {listed!r}"

    again = _refusal(lambda: aos.delete_package(PackageID=package_id))
    assert again == _GONE, f"DeletePackage of the deleted package: {again!r}, expected {_GONE!r}"
    still = _by_id(aos, package_id)["PackageDetailsList"]
    assert still == [], f"the refused second delete left the package described: {still!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
