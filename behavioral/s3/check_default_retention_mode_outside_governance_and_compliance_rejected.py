"""default-retention-mode-outside-governance-and-compliance-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-retention-mode-outside-governance-and-compliance-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, answering {result!r}")


def _config(mode: str) -> dict:
    return {
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": {"Mode": mode, "Days": 1}},
    }


def _default_of(s3, bucket: str):
    cfg = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    return cfg.get("Rule", {}).get("DefaultRetention")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A bucket's default retention mode takes GOVERNANCE or COMPLIANCE, either replacing the other;
    a lower-case mode is refused and the stored default stays as it was. No object is written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_DefaultRetention.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rmode-")
    args = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=_config("GOVERNANCE"))
    first = _default_of(s3, bucket)
    assert first == {"Mode": "GOVERNANCE", "Days": 1}, (
        f"the GOVERNANCE default read back as {first!r}"
    )

    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=_config("COMPLIANCE"))
    second = _default_of(s3, bucket)
    assert second == {"Mode": "COMPLIANCE", "Days": 1}, (
        f"replacing GOVERNANCE with COMPLIANCE read back as {second!r}"
    )

    got = _refusal(
        lambda: s3.put_object_lock_configuration(
            Bucket=bucket, ObjectLockConfiguration=_config("governance")
        )
    )
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"the lower-case mode 'governance' answered {got!r}"

    kept = _default_of(s3, bucket)
    assert kept == {"Mode": "COMPLIANCE", "Days": 1}, (
        f"the refused mode changed the stored default to {kept!r}"
    )

    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration=_config("GOVERNANCE"))
    back = _default_of(s3, bucket)
    assert back == {"Mode": "GOVERNANCE", "Days": 1}, (
        f"the legal neighbour GOVERNANCE, sent after the refusal, read back as {back!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
