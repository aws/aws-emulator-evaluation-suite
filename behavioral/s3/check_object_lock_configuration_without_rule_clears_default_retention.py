"""object-lock-configuration-without-rule-clears-default-retention."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-configuration-without-rule-clears-default-retention"
GROUP = "object-lock-default-retention"
SERVICES = ["s3"]

_TAG = {"TagSet": [{"Key": "sim2real", "Value": "object-lock-clear-default"}]}


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; only NoSuchBucket is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A lock configuration that names ObjectLockEnabled without a Rule removes the bucket's
    default retention: the read-back carries no Rule and a new object gets no retention.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-olclear-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one region that refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging=_TAG)

    rule = {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}}
    s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": rule})
    with_rule = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert with_rule == {"ObjectLockEnabled": "Enabled", "Rule": rule}, (
        f"the configuration with a default rule must read back as written; got {with_rule!r}")

    s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration={"ObjectLockEnabled": "Enabled"})
    cleared = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert cleared == {"ObjectLockEnabled": "Enabled"}, (
        f"a configuration written without a Rule must read back with Object Lock enabled and no "
        f"default rule; got {cleared!r}")

    versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert versioning == "Enabled", (
        f"clearing the default rule must leave versioning Enabled; got {versioning!r}")

    key = "written-after-clear.txt"
    put = s3.put_object(Bucket=bucket, Key=key, Body=b"no default retention applies")
    head = s3.head_object(Bucket=bucket, Key=key, VersionId=put["VersionId"])
    lock_fields = {k: head[k] for k in ("ObjectLockMode", "ObjectLockRetainUntilDate") if k in head}
    assert lock_fields == {}, (
        f"an object written after the rule was removed must carry no retention; got {lock_fields!r}")

    got = _refusal(lambda: s3.get_object_retention(
        Bucket=bucket, Key=key, VersionId=put["VersionId"]))
    want = ("NoSuchObjectLockConfiguration",
            "The specified object does not have a ObjectLock configuration")
    assert got == want, (
        f"GetObjectRetention on the unretained version must answer {want!r}; got {got!r}")

    body = s3.get_object(Bucket=bucket, Key=key, VersionId=put["VersionId"])["Body"].read()
    assert body == b"no default retention applies", f"stored body read back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
