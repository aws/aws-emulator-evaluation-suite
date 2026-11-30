"""restore-object-tier-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-tier-outside-enum-rejected"
GROUP = "restore"
SERVICES = ["s3"]

_SCHEMA_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _restore(s3, bucket: str, key: str, tier: str):
    return lambda: s3.restore_object(
        Bucket=bucket,
        Key=key,
        RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": tier}},
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """RestoreObject's retrieval tier is one of Expedited, Standard or Bulk, matched exactly.

    An unknown tier or a lower-cased one is refused and starts no restore; Bulk then starts one.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-rtier-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    key = "archive/ledger.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"archived ledger line\n", StorageClass="GLACIER")
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER", (
        f"the archived object reports storage class {head.get('StorageClass')!r}, not 'GLACIER'"
    )

    for tier in ("Instant", "bulk"):
        got = _refusal(_restore(s3, bucket, key, tier))
        assert got == ("MalformedXML", _SCHEMA_MESSAGE), (
            f"RestoreObject with Tier {tier!r} answered {got!r}; expected MalformedXML with the "
            f"schema-validation message"
        )
        after = s3.head_object(Bucket=bucket, Key=key)
        assert "Restore" not in after, (
            f"a refused restore with Tier {tier!r} still left a Restore header: "
            f"{after.get('Restore')!r}"
        )

    accepted = s3.restore_object(
        Bucket=bucket,
        Key=key,
        RestoreRequest={"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}},
    )
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"a Bulk restore of an archived object answered HTTP {status!r}, not 202"

    # The restore may still be running or already done; either way HeadObject now reports it.
    restore = s3.head_object(Bucket=bucket, Key=key).get("Restore", "")
    assert restore.startswith('ongoing-request="'), (
        f"after the Bulk restore was accepted the object's Restore header is {restore!r}, "
        f"expected an ongoing-request record"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
