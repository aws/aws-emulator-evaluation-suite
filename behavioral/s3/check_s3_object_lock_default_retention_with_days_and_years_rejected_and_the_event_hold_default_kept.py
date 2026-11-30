"""s3-object-lock-default-retention-with-days-and-years-rejected-and-the-event-hold-default-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-lock-default-retention-with-days-and-years-rejected-and-the-event-hold-default-kept"
GROUP = "object-lock"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _default_retention(s3, bucket: str) -> dict:
    cfg = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    assert cfg["ObjectLockEnabled"] == "Enabled", f"ObjectLockEnabled read back as {cfg!r}"
    return cfg["Rule"]["DefaultRetention"]


def _put_default(s3, bucket: str, retention: dict) -> None:
    s3.put_object_lock_configuration(Bucket=bucket, ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled",
        "Rule": {"DefaultRetention": retention},
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A default retention naming both Days and Years is refused and leaves the bucket's event-hold
    default as GetObjectLockConfiguration last returned it; the same rule with Days alone is applied.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-olock-")
    params: dict = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    # No object is ever written, so the bucket deletes with nothing under retention.
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    _put_default(s3, bucket, {"Mode": "GOVERNANCE", "Years": 1})
    fixed = _default_retention(s3, bucket)
    assert fixed["Mode"] == "GOVERNANCE", f"Mode read back as {fixed!r}"
    assert fixed["Years"] == 1, f"Years read back as {fixed!r}"
    assert "Days" not in fixed and "DefaultEventHold" not in fixed, f"unset periods read back: {fixed!r}"

    _put_default(s3, bucket, {"Mode": "GOVERNANCE", "DefaultEventHold": {"Days": 3}})
    held = _default_retention(s3, bucket)
    assert held["Mode"] == "GOVERNANCE", f"Mode read back as {held!r}"
    assert held["DefaultEventHold"] == {"Days": 3}, f"DefaultEventHold read back as {held!r}"
    assert "Years" not in held and "Days" not in held, f"the fixed period outlived its replacement: {held!r}"

    got = _refusal(lambda: _put_default(s3, bucket, {"Mode": "GOVERNANCE", "Days": 1, "Years": 1}))
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema"), (
        f"a default retention with both Days and Years answered {got!r}"
    )
    after = _default_retention(s3, bucket)
    assert after == held, f"the refused put changed the default retention from {held!r} to {after!r}"

    _put_default(s3, bucket, {"Mode": "GOVERNANCE", "Days": 1})
    days = _default_retention(s3, bucket)
    assert days == {"Mode": "GOVERNANCE", "Days": 1}, f"the Days-only default read back as {days!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
