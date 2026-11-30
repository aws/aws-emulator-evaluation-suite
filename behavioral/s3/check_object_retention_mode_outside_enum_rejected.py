"""object-retention-mode-outside-enum-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-retention-mode-outside-enum-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_REFUSED_CODE = "MalformedXML"
_REFUSED_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _refusal(fn):
    """(Code, Message) of the ClientError fn() raises; a success fails with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """PutObjectRetention refuses a Mode other than GOVERNANCE or COMPLIANCE, matched case-sensitively,
    and leaves the version unlocked; GOVERNANCE with the same date is stored and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectRetention.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3ret-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    key = "ledger/entry.txt"
    put = s3.put_object(Bucket=bucket, Key=key, Body=b"retained entry")
    version = put["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda v=version: s3.delete_object(
            Bucket=bucket, Key=key, VersionId=v, BypassGovernanceRetention=True
        ),
        "NoSuchKey", "NoSuchVersion",
    ))

    until = (datetime.now(timezone.utc) + timedelta(days=1)).replace(microsecond=0)
    for mode in ("INDEFINITE", "governance"):
        code, message = _refusal(lambda m=mode: s3.put_object_retention(
            Bucket=bucket, Key=key, VersionId=version,
            Retention={"Mode": m, "RetainUntilDate": until},
        ))
        assert code == _REFUSED_CODE, f"Mode {mode!r} was refused with {code!r}: {message!r}"
        assert message == _REFUSED_MESSAGE, f"Mode {mode!r} refusal message was {message!r}"

    code, message = _refusal(
        lambda: s3.get_object_retention(Bucket=bucket, Key=key, VersionId=version)
    )
    assert code == "NoSuchObjectLockConfiguration", (
        f"after the refused modes the version's retention read gave {code!r}: {message!r}"
    )
    assert message == "The specified object does not have a ObjectLock configuration", (
        f"unexpected message for a version with no retention: {message!r}"
    )

    s3.put_object_retention(
        Bucket=bucket, Key=key, VersionId=version,
        Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until},
    )
    stored = s3.get_object_retention(Bucket=bucket, Key=key, VersionId=version)["Retention"]
    assert stored["Mode"] == "GOVERNANCE", f"stored retention mode was {stored['Mode']!r}"
    assert stored["RetainUntilDate"] == until, (
        f"stored retain-until date was {stored['RetainUntilDate']!r}, expected {until!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=key, VersionId=version)
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"HeadObject reported lock mode {head.get('ObjectLockMode')!r} for the retained version"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
