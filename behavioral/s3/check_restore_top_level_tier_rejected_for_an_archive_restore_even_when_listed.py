"""restore-top-level-tier-rejected-for-an-archive-restore-even-when-listed."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-top-level-tier-rejected-for-an-archive-restore-even-when-listed"
GROUP = "restore"
SERVICES = ["s3"]

RESTORE_WAIT_S = 900
_BYTES = b"top-level tier probe: archived content\n"
_SCHEMA_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _restore_header(s3, bucket: str, key: str) -> str:
    return s3.head_object(Bucket=bucket, Key=key).get("Restore", "")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An archive restore carrying the top-level Tier element is refused for an unlisted value
    and for Expedited alike, while Expedited under GlacierJobParameters restores the object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rtop-")
    key = "cold/top-level-tier.bin"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object(Bucket=bucket, Key=key, Body=_BYTES, StorageClass="GLACIER")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))
    assert _restore_header(s3, bucket, key) == "", "a fresh archive already reports a restore"

    for tier in ("Archive", "Expedited"):
        got = _refusal(lambda t=tier: s3.restore_object(
            Bucket=bucket, Key=key, RestoreRequest={"Days": 1, "Tier": t}
        ))
        assert got == _SCHEMA_REFUSAL, f"an archive restore with top-level Tier {tier!r} gave {got!r}"
        header = _restore_header(s3, bucket, key)
        assert header == "", f"the refused {tier!r} restore still started one: {header!r}"

    accepted = s3.restore_object(
        Bucket=bucket, Key=key,
        RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Expedited"}},
    )
    code = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert code == 202, f"the restore naming Expedited under GlacierJobParameters answered {code}"

    budget_s = max(10.0, min(RESTORE_WAIT_S, ctx.time_left() - 45.0))
    deadline = time.monotonic() + budget_s
    header = _restore_header(s3, bucket, key)
    while 'ongoing-request="false"' not in header:
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished restore after {budget_s:.0f}s; header {header!r}")
        time.sleep(2)
        header = _restore_header(s3, bucket, key)

    assert "expiry-date=" in header, f"the finished restore carries no expiry: {header!r}"
    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert data == _BYTES, f"the restored object read {data!r}, expected {_BYTES!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
