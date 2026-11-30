"""lifecycle-expiration-days-with-expired-delete-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-days-with-expired-delete-marker-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _drop_bucket(s3, bucket: str) -> None:
    """Delete ``bucket`` (it holds no objects); only NoSuchBucket means it is already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _rule(rule_id: str, expiration: dict) -> dict:
    return {"ID": rule_id, "Status": "Enabled", "Filter": {"Prefix": "logs/"},
            "Expiration": expiration}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle Expiration naming both Days and ExpiredObjectDeleteMarker is refused and leaves
    the stored configuration as it was, while each element alone is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleExpiration.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcdm-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    marker_only = _rule("markers", {"ExpiredObjectDeleteMarker": True})
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [marker_only]})

    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [
            _rule("both", {"Days": 30, "ExpiredObjectDeleteMarker": True})]},
    ))
    assert got == _REFUSAL, f"Days with ExpiredObjectDeleteMarker gave {got!r}, expected {_REFUSAL!r}"

    kept = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    summary = [(r["ID"], r["Expiration"]) for r in kept]
    assert summary == [("markers", {"ExpiredObjectDeleteMarker": True})], (
        f"after the refusal the stored rules are {summary!r}, expected the delete-marker rule alone"
    )

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_rule("days", {"Days": 30})]})
    replaced = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    summary = [(r["ID"], r["Expiration"]) for r in replaced]
    assert summary == [("days", {"Days": 30})], (
        f"a Days-only expiration stored {summary!r}, expected the days rule alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
