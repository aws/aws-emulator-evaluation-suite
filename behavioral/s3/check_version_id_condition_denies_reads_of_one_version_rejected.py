"""version-id-condition-denies-reads-of-one-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-id-condition-denies-reads-of-one-version-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

_KEY = "contract.txt"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(call):
    """(code, message) of the refusal ``call`` meets; an accepted call raises instead."""
    try:
        out = call()
    except ClientError as exc:
        detail = exc.response.get("Error", {})
        return detail.get("Code"), detail.get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _delete_all_versions(s3, bucket: str) -> None:
    """Remove the policy, every version and delete marker, then the bucket."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        entries = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                   for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if entries:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": entries}).get("Errors", [])
            if errors:
                raise AssertionError(f"versions survived the teardown: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _assert_version_id(value, what: str) -> None:
    """A write to a versioning-enabled bucket returns a real version id, never the null version."""
    assert isinstance(value, str) and 0 < len(value) <= 1024 and value != "null", (
        f"{what} to a versioning-enabled bucket returned version id {value!r}")


def _read(s3, bucket: str, **version) -> bytes:
    return s3.get_object(Bucket=bucket, Key=_KEY, **version)["Body"].read()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:GetObjectVersion for one s3:VersionId refuses reads naming that
    version; the other version reads by id, and a versionless read serves it once it is latest.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/RetrievingObjectVersions.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    bucket = ctx.unique_name("sim2real-behav-vidc-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _delete_all_versions(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"draft terms")["VersionId"]
    _assert_version_id(first, "the first write")
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"signed terms")["VersionId"]
    _assert_version_id(second, "the second write")
    assert first != second, "two writes to a versioned key returned the same version id"

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "HideOneVersion",
            "Effect": "Deny",
            "Principal": {"AWS": ctx.account},
            "Action": "s3:GetObjectVersion",
            "Resource": f"arn:aws:s3:::{bucket}/{_KEY}",
            "Condition": {"StringEquals": {"s3:VersionId": first}},
        }],
    }))

    # Wait for the new policy to be enforced: two AccessDenied answers in a row.
    left = ctx.time_left()
    budget = 30.0 if left is None else max(5.0, min(30.0, left - 10.0))
    deadline = time.monotonic() + budget
    streak, last = 0, None
    while streak < 2:
        try:
            last = ("served", _read(s3, bucket, VersionId=first))
            streak = 0
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            streak = streak + 1 if last[0] == "AccessDenied" else 0
        if streak < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"the version read was not denied within {budget:.0f}s: {last!r}")
            time.sleep(1.0)

    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:GetObjectVersion on resource: "
            f'"arn:aws:s3:::{bucket}/{_KEY}" with an explicit deny in a resource-based policy')
    got = _error_of(lambda: _read(s3, bucket, VersionId=first))
    assert got == want, f"reading the denied version answered {got!r}, expected {want!r}"

    other = _read(s3, bucket, VersionId=second)
    assert other == b"signed terms", f"the version the policy does not name read as {other!r}"
    latest = _read(s3, bucket)
    assert latest == b"signed terms", f"a versionless read returned {latest!r}"

    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=second)
    current = _read(s3, bucket)
    assert current == b"draft terms", (
        f"with the newer version removed, a versionless read returned {current!r}")
    got = _error_of(lambda: _read(s3, bucket, VersionId=first))
    assert got == want, f"the same version addressed by id answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
