"""lifecycle-single-tag-filter-with-abort-multipart-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-single-tag-filter-with-abort-multipart-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_TAG = {"Key": "retention", "Value": "short"}
_ABORT = {"DaysAfterInitiation": 3}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _rule_ids(s3, bucket: str) -> list[str]:
    try:
        rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return []
        raise
    return sorted(r["ID"] for r in rules)


def _settled_rule_ids(ctx, s3, bucket: str, want: list[str]) -> list[str]:
    """Poll the stored rule IDs until they equal ``want``; the configuration settles shortly."""
    deadline = time.monotonic() + max(15.0, min(90.0, _time_left(ctx) - 30.0))
    while True:
        got = _rule_ids(s3, bucket)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A rule whose filter is a single object tag may expire objects but may not abort incomplete
    multipart uploads; that rule is refused and the bucket keeps its previous configuration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lct")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    # Legal neighbours: the same tag filter with an expiration, and an abort scoped by prefix.
    control = [
        {"ID": "tag-expire", "Status": "Enabled", "Filter": {"Tag": _TAG},
         "Expiration": {"Days": 30}},
        {"ID": "prefix-abort", "Status": "Enabled", "Filter": {"Prefix": "staging/"},
         "AbortIncompleteMultipartUpload": _ABORT},
    ]
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": control}
    )
    stored = _settled_rule_ids(ctx, s3, bucket, ["prefix-abort", "tag-expire"])
    assert stored == ["prefix-abort", "tag-expire"], f"control rules stored as {stored!r}"

    refused = control + [
        {"ID": "tag-abort", "Status": "Enabled", "Filter": {"Tag": _TAG},
         "AbortIncompleteMultipartUpload": _ABORT},
    ]
    got = _refusal(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": refused}
        )
    )
    expected = ("InvalidRequest", "AbortIncompleteMultipartUpload cannot be specified with Tags.")
    assert got == expected, f"a single-tag filter with an abort action gave {got!r}, expected {expected!r}"

    after = _rule_ids(s3, bucket)
    assert after == ["prefix-abort", "tag-expire"], (
        f"the refused put changed the stored rules to {after!r}"
    )

    # Restore: dropping the tag filter from the abort rule makes the same rule set acceptable.
    fixed = control + [
        {"ID": "tag-abort", "Status": "Enabled", "Filter": {"Prefix": "uploads/"},
         "AbortIncompleteMultipartUpload": _ABORT},
    ]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": fixed})
    final = _settled_rule_ids(ctx, s3, bucket, ["prefix-abort", "tag-abort", "tag-expire"])
    assert final == ["prefix-abort", "tag-abort", "tag-expire"], (
        f"the prefix-scoped abort rule was not stored; rules are {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
