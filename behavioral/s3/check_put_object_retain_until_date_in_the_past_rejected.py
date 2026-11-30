"""put-object-retain-until-date-in-the-past-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-retain-until-date-in-the-past-rejected"
GROUP = "object-lock-rejection"
SERVICES = ["s3"]

_BODY = b"governance-retention-must-name-a-future-date"
_PAST_RETENTION = ("InvalidArgument", "The retain until date must be in the future!")


def _teardown(undo, *not_found: str):
    """Cleanup running undo(); only the resource's own not_found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def expect_error(fn, code, message):
    got_code, got_message = _error(fn)
    assert got_code == code, f"expected error code {code!r}, got {got_code!r}: {got_message!r}"
    assert got_message == message, f"expected message {message!r}, got {got_message!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutObject with an ObjectLockRetainUntilDate in the past is refused on a lock-enabled
    bucket and stores nothing, and the same key under a future date is accepted and reads back
    with that mode and date."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-lockpast-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "under-lock"
    stale_date = datetime.now(timezone.utc) - timedelta(days=1)

    expect_error(
        lambda: s3.put_object(
            Bucket=bucket, Key=key, Body=_BODY,
            ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=stale_date,
        ),
        *_PAST_RETENTION,
    )

    after_refusal = s3.list_objects_v2(Bucket=bucket)
    assert after_refusal.get("KeyCount", 0) == 0, (
        f"the refused PutObject left {after_refusal.get('KeyCount')} object(s) behind; "
        "a rejected call must create nothing"
    )

    sound_date = datetime.now(timezone.utc) + timedelta(days=1)
    accepted = s3.put_object(
        Bucket=bucket, Key=key, Body=_BODY,
        ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=sound_date,
    )
    version_id = accepted["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(
            Bucket=bucket, Key=key, VersionId=version_id, BypassGovernanceRetention=True
        ),
        "NoSuchKey", "NoSuchVersion",
    ))

    locked = s3.head_object(Bucket=bucket, Key=key)
    assert locked["ObjectLockMode"] == "GOVERNANCE", (
        f"the accepted object reports ObjectLockMode={locked.get('ObjectLockMode')!r}, want "
        "'GOVERNANCE'"
    )
    assert abs((locked["ObjectLockRetainUntilDate"] - sound_date).total_seconds()) < 1.0, (
        f"the accepted object reports ObjectLockRetainUntilDate="
        f"{locked['ObjectLockRetainUntilDate']!r}, want {sound_date!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
