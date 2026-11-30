"""lifecycle-filter-prefix-beside-object-size-rejected-until-wrapped-in-and."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-filter-prefix-beside-object-size-rejected-until-wrapped-in-and"
GROUP = "lifecycle"
SERVICES = ["s3"]

_MALFORMED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)
_NO_CONFIG = ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist")


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _filters_converge(ctx, s3, bucket: str, want: dict) -> dict:
    """Read the stored rule filters until they equal ``want``; raises with the last read."""
    budget = max(10.0, min(60.0, _time_left(ctx) - 30.0))
    start = time.monotonic()
    while True:
        rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        stored = {r["ID"]: r["Filter"] for r in rules}
        if stored == want:
            return stored
        if time.monotonic() - start > budget:
            raise AssertionError(f"stored filters {stored!r}, expected {want!r}")
        time.sleep(2.0)


def _rule(rule_id: str, rule_filter: dict) -> dict:
    return {
        "ID": rule_id,
        "Status": "Enabled",
        "Filter": rule_filter,
        "Expiration": {"Days": 30},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lifecycle Filter holding Prefix and ObjectSizeGreaterThan as siblings is MalformedXML and
    stores nothing; the same two predicates inside And are accepted and read back as written.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcand-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    siblings = {"Prefix": "logs/", "ObjectSizeGreaterThan": 2048}
    got = _refusal(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [_rule("siblings", siblings)]},
        )
    )
    assert got == _MALFORMED, f"Prefix beside ObjectSizeGreaterThan answered {got!r}"
    absent = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent == _NO_CONFIG, f"after the refused put the lifecycle read answered {absent!r}"

    wrapped = {"And": {"Prefix": "logs/", "ObjectSizeGreaterThan": 2048}}
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={
            "Rules": [_rule("wrapped", wrapped), _rule("prefix-only", {"Prefix": "tmp/"})]
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_bucket_lifecycle(Bucket=bucket), "NoSuchBucket")
    )
    want = {"wrapped": wrapped, "prefix-only": {"Prefix": "tmp/"}}
    _filters_converge(ctx, s3, bucket, want)

    again = _refusal(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [_rule("siblings", siblings)]},
        )
    )
    assert again == _MALFORMED, f"the sibling filter over a live configuration answered {again!r}"
    kept = _filters_converge(ctx, s3, bucket, want)
    assert set(kept) == {"wrapped", "prefix-only"}, f"a refused put replaced the rules: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
