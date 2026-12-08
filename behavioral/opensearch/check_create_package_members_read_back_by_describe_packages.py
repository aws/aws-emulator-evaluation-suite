"""create-package-members-read-back-by-describe-packages."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-package-members-read-back-by-describe-packages"
GROUP = "packages"
SERVICES = ["opensearch"]

_DICTIONARY = b"sofa, couch, settee\nlaptop, notebook computer\n"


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


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _describe_one(aos, package_id: str) -> list:
    resp = aos.describe_packages(Filters=[{"Name": "PackageID", "Value": [package_id]}])
    return resp["PackageDetailsList"]


def _until_available(ctx, aos, package_id: str) -> dict:
    """Poll DescribePackages until the package leaves its import states; return the entry."""
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    last = None
    while True:
        found = _describe_one(aos, package_id)
        last = found[0]["PackageStatus"] if found else None
        if last in {"AVAILABLE", "COPY_FAILED", "VALIDATION_FAILED"}:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"package never reached AVAILABLE; last status {last!r}")
        time.sleep(2)


def _delete_package(ctx, aos, package_id: str) -> None:
    """Delete the package and poll until DescribePackages no longer lists it."""
    try:
        aos.delete_package(PackageID=package_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        if not _describe_one(aos, package_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError("package still listed after its delete")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribePackages returns each member CreatePackage set on a dictionary package, with the
    value it was given, once the package is AVAILABLE.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_CreatePackage.html
    """
    aos = ctx.client("opensearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-pkgsrc-")
    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    key = "dictionaries/synonyms.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=_DICTIONARY)

    name = ctx.unique_name("sim2real-pkgrel-")
    description = f"synonym dictionary {name[-6:]} for furniture terms"
    created = aos.create_package(
        PackageName=name,
        PackageType="TXT-DICTIONARY",
        PackageDescription=description,
        PackageSource={"S3BucketName": bucket, "S3Key": key},
    )["PackageDetails"]
    package_id = created["PackageID"]
    ctx.on_cleanup(lambda pid=package_id: _delete_package(ctx, aos, pid))
    assert re.fullmatch(r"[FG][0-9]+|pkg-[a-f0-9]+", package_id), (
        f"CreatePackage returned PackageID {package_id!r}, outside the modelled pattern"
    )

    listed = _until_available(ctx, aos, package_id)
    assert listed["PackageStatus"] == "AVAILABLE", (
        f"the dictionary import ended {listed['PackageStatus']!r}: {listed.get('ErrorDetails')!r}"
    )
    expected = {
        "PackageID": package_id,
        "PackageName": name,
        "PackageType": "TXT-DICTIONARY",
        "PackageDescription": description,
    }
    got = {k: listed.get(k) for k in expected}
    assert got == expected, f"DescribePackages returned {got!r}, expected {expected!r}"

    by_name = aos.describe_packages(Filters=[{"Name": "PackageName", "Value": [name]}])
    ids = [p["PackageID"] for p in by_name["PackageDetailsList"]]
    assert ids == [package_id], f"a PackageName filter for the new name returned ids {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
