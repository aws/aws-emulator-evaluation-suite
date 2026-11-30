"""object-lock-default-retention-with-days-and-years-rejected."""
from __future__ import annotations

import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-default-retention-with-days-and-years-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_EXPECTED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _refused_with(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the rule was accepted, answer {answer!r}")


def _purge(s3, bucket: str) -> None:
    """Delete the bucket's versions with the governance bypass, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"],
                                 BypassGovernanceRetention=True)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A default retention naming both Days and Years is refused and leaves uploads unlocked;
    Years alone is accepted and the next upload is locked for about that many years.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lockboth-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _purge(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    both = {"ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1, "Years": 1}}}
    got = _refused_with(lambda: s3.put_object_lock_configuration(
        Bucket=bucket, ObjectLockConfiguration=both))
    assert got == _EXPECTED, f"Days with Years gave {got!r}, expected {_EXPECTED!r}"

    config = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert "Rule" not in config, f"the refused rule was stored: {config!r}"
    first = s3.put_object(Bucket=bucket, Key="first.txt", Body=b"first")
    head = s3.head_object(Bucket=bucket, Key="first.txt", VersionId=first["VersionId"])
    assert "ObjectLockRetainUntilDate" not in head, (
        f"an upload after the refused rule is retained until {head.get('ObjectLockRetainUntilDate')!r}"
    )

    years = {"ObjectLockEnabled": "Enabled",
             "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Years": 1}}}
    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=years)
    config = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert config == years, f"the Years-only rule reads back as {config!r}"

    start = datetime.datetime.now(datetime.timezone.utc)
    second = s3.put_object(Bucket=bucket, Key="second.txt", Body=b"second")
    head = s3.head_object(Bucket=bucket, Key="second.txt", VersionId=second["VersionId"])
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"an upload under the Years rule carries mode {head.get('ObjectLockMode')!r}"
    )
    until = head["ObjectLockRetainUntilDate"]
    assert start + datetime.timedelta(days=364) <= until <= start + datetime.timedelta(days=367), (
        f"retain-until {until!r} is not about one year after the upload at {start!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
