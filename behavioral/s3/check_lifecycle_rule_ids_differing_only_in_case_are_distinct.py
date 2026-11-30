"""lifecycle-rule-ids-differing-only-in-case-are-distinct."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-rule-ids-differing-only-in-case-are-distinct"
GROUP = "lifecycle"
SERVICES = ["s3"]

_DUPLICATE_ID = ("InvalidArgument", "Rule ID must be unique. Found same ID for more than one rule")


def _rule(rule_id: str, prefix: str, days: int) -> dict:
    return {"ID": rule_id, "Status": "Enabled", "Filter": {"Prefix": prefix}, "Expiration": {"Days": days}}


def _code_and_message(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the configuration was expected to be refused but was stored: {answer!r}")


def _stored(s3, bucket: str, want: list, budget_s: float) -> list:
    """Poll GetBucketLifecycleConfiguration until its (ID, prefix, days) rows equal ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            rows = sorted((r["ID"], r["Filter"]["Prefix"], r["Expiration"]["Days"]) for r in rules)
        except ClientError as exc:
            rows = [exc.response["Error"]["Code"]]
        if rows == want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"the stored lifecycle rules read {rows!r}, expected {want!r}")
        time.sleep(1)


def _remove_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Lifecycle rule IDs are unique by exact value: IDs differing only in letter case or a trailing
    space are stored as separate rules, while a byte-identical ID is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcid-").lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    budget = max(15.0, min(60.0, ctx.time_left() / 4))

    cased = [_rule("Expire-Logs", "logs/", 30), _rule("expire-logs", "tmp/", 7),
             _rule("expire-logs ", "cache/", 3)]
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": cased})
    ctx.on_cleanup(lambda: s3.delete_bucket_lifecycle(Bucket=bucket))
    want = sorted([("Expire-Logs", "logs/", 30), ("expire-logs", "tmp/", 7), ("expire-logs ", "cache/", 3)])
    _stored(s3, bucket, want, budget)

    clash = [_rule("expire-logs", "tmp/", 7), _rule("expire-logs", "scratch/", 1)]
    got = _code_and_message(
        lambda: s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": clash})
    )
    assert got == _DUPLICATE_ID, f"two rules with one exact ID answered {got!r}"

    held = _stored(s3, bucket, want, budget)
    assert ("expire-logs", "scratch/", 1) not in held, f"the refused rule was stored: {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
