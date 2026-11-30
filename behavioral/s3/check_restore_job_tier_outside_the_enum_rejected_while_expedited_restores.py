"""restore-job-tier-outside-the-enum-rejected-while-expedited-restores."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-job-tier-outside-the-enum-rejected-while-expedited-restores"
GROUP = "restore"
SERVICES = ["s3"]

RESTORE_WAIT_S = 900
_PAYLOAD = b"flexible retrieval archive, tier enum\n"
_SCHEMA_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)
_ARCHIVED_READ = ("InvalidObjectState", "The operation is not valid for the object's storage class")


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


def _job(tier: str) -> dict:
    return {"Days": 1, "GlacierJobParameters": {"Tier": tier}}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A restore whose job Tier is outside Standard, Bulk and Expedited is refused and starts
    nothing, while the same request with Tier Expedited restores the archived bytes for reading.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rjob-")
    key = "vault/job-tier.txt"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD, StorageClass="GLACIER")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER", (
        f"the object was stored as {head.get('StorageClass')!r}, expected 'GLACIER'"
    )
    assert "Restore" not in head, f"a fresh archive already reports a restore: {head['Restore']!r}"

    got = _refusal(lambda: s3.restore_object(Bucket=bucket, Key=key, RestoreRequest=_job("Instant")))
    assert got == ("MalformedXML", _SCHEMA_MESSAGE), (
        f"a restore with job Tier 'Instant' was refused with {got!r}"
    )

    after = s3.head_object(Bucket=bucket, Key=key)
    assert "Restore" not in after, (
        f"the refused restore still started one: x-amz-restore is {after['Restore']!r}"
    )
    got = _refusal(lambda: s3.get_object(Bucket=bucket, Key=key))
    assert got == _ARCHIVED_READ, (
        f"reading the still-archived object gave {got!r}, expected {_ARCHIVED_READ!r}"
    )

    started = s3.restore_object(Bucket=bucket, Key=key, RestoreRequest=_job("Expedited"))
    status = started["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the first restore with job Tier 'Expedited' answered {status}, not 202"

    budget_s = max(10.0, min(RESTORE_WAIT_S, ctx.time_left() - 45.0))
    deadline = time.monotonic() + budget_s
    while True:
        restore = s3.head_object(Bucket=bucket, Key=key).get("Restore", "")
        if 'ongoing-request="false"' in restore:
            break
        assert restore == 'ongoing-request="true"', (
            f"while restoring, x-amz-restore read {restore!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"the expedited restore did not finish in {budget_s:.0f}s")
        time.sleep(2)

    assert "expiry-date=" in restore, f"a finished restore names no expiry: {restore!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PAYLOAD, f"the restored object read back {body!r}, expected {_PAYLOAD!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
