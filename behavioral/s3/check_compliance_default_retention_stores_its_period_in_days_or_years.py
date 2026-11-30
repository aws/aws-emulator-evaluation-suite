"""compliance-default-retention-stores-its-period-in-days-or-years."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compliance-default-retention-stores-its-period-in-days-or-years"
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


def _lock_bucket(ctx, s3) -> str:
    """A new, empty, tagged bucket created with Object Lock enabled."""
    name = ctx.unique_name("sim2real-cdret-")
    args = {"Bucket": name, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return name


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A COMPLIANCE default retention is stored with a Days period, then replaced by a Years one;
    a rule naming both periods is refused and leaves the stored rule as it was. No object is written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html
    """
    s3 = ctx.client("s3")
    bucket = _lock_bucket(ctx, s3)

    s3.put_object_lock_configuration(
        Bucket=bucket,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
        },
    )
    stored = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert stored.get("ObjectLockEnabled") == "Enabled", (
        f"ObjectLockEnabled read back as {stored.get('ObjectLockEnabled')!r}, expected 'Enabled'"
    )
    assert stored.get("Rule", {}).get("DefaultRetention") == {"Mode": "COMPLIANCE", "Days": 1}, (
        f"the default retention read back as {stored.get('Rule')!r}, "
        "expected {'DefaultRetention': {'Mode': 'COMPLIANCE', 'Days': 1}}"
    )

    s3.put_object_lock_configuration(
        Bucket=bucket,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 1}},
        },
    )
    swapped = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert swapped.get("Rule", {}).get("DefaultRetention") == {"Mode": "COMPLIANCE", "Years": 1}, (
        f"after replacing the period the rule read back as {swapped.get('Rule')!r}, "
        "expected {'DefaultRetention': {'Mode': 'COMPLIANCE', 'Years': 1}} with no Days"
    )

    got = _refusal(
        lambda: s3.put_object_lock_configuration(
            Bucket=bucket,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1, "Years": 1}},
            },
        )
    )
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), f"a default retention naming both Days and Years answered {got!r}"

    after = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert after.get("Rule", {}).get("DefaultRetention") == {"Mode": "COMPLIANCE", "Years": 1}, (
        f"the refused request changed the stored rule to {after.get('Rule')!r}"
    )

    listed = s3.list_object_versions(Bucket=bucket)
    leaked = listed.get("Versions", []) + listed.get("DeleteMarkers", [])
    assert leaked == [], f"the bucket holds versions nothing wrote: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
