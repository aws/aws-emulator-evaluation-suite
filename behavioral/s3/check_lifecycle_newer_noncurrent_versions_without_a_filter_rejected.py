"""lifecycle-newer-noncurrent-versions-without-a-filter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-newer-noncurrent-versions-without-a-filter-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; succeeding is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put(s3, bucket: str, rule: dict) -> None:
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [rule]}
    )


def _rules_once_shown(ctx, s3, bucket: str, rule_id: str) -> list:
    """The bucket's rules once a read lists ``rule_id`` alone; lifecycle reads converge late."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (left or 60.0) - 30.0))
    seen = None
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            seen = [r.get("ID") for r in rules]
            if seen == [rule_id]:
                return rules
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            seen = exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"rule {rule_id!r} never read back alone: {seen!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule retaining NewerNoncurrentVersions must carry a Filter: on a legacy rule-level
    Prefix it is refused InvalidRequest, while the same action under a Filter is stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcnv-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    keep_two = {"NoncurrentDays": 30, "NewerNoncurrentVersions": 2}
    code, message = _refusal(
        lambda: _put(s3, bucket, {
            "ID": "keep-two",
            "Prefix": "ledger/",
            "Status": "Enabled",
            "NoncurrentVersionExpiration": keep_two,
        })
    )
    assert (code, message) == (
        "InvalidRequest",
        "NewerNoncurrentVersions element can only be used in Lifecycle V2.",
    ), f"NewerNoncurrentVersions on a rule with no Filter answered {(code, message)!r}"

    code, message = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert (code, message) == (
        "NoSuchLifecycleConfiguration",
        "The lifecycle configuration does not exist",
    ), f"after the refused put the bucket's lifecycle read answered {(code, message)!r}"

    # The legacy Prefix form itself stays legal when no newer-version count is retained.
    _put(s3, bucket, {
        "ID": "days-only",
        "Prefix": "ledger/",
        "Status": "Enabled",
        "NoncurrentVersionExpiration": {"NoncurrentDays": 30},
    })
    legacy = _rules_once_shown(ctx, s3, bucket, "days-only")
    assert [(r["ID"], r["NoncurrentVersionExpiration"]) for r in legacy] == [
        ("days-only", {"NoncurrentDays": 30})
    ], f"the legacy-prefix rule read back as {legacy!r}"

    _put(s3, bucket, {
        "ID": "keep-two",
        "Filter": {"Prefix": "ledger/"},
        "Status": "Enabled",
        "NoncurrentVersionExpiration": keep_two,
    })
    stored = _rules_once_shown(ctx, s3, bucket, "keep-two")
    assert [(r["ID"], r.get("Filter"), r["NoncurrentVersionExpiration"]) for r in stored] == [
        ("keep-two", {"Prefix": "ledger/"}, keep_two)
    ], f"the filtered rule read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
