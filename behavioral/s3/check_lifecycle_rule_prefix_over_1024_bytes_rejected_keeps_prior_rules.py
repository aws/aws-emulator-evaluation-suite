"""lifecycle-rule-prefix-over-1024-bytes-rejected-keeps-prior-rules."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lifecycle-rule-prefix-over-1024-bytes-rejected-keeps-prior-rules'
GROUP = 'lifecycle-configuration'
SERVICES = ['s3']

# 342 characters each; the 'ß' is two UTF-8 bytes.
_AT_BOUND = "ß" * 341 + "logs/" + "q" * 337
_PAST_BOUND = "ß" * 342 + "logs/" + "q" * 336
_LEGACY_AT_BOUND = "ß" * 341 + "arch/" + "q" * 337
_REFUSAL = ("InvalidRequest", "The maximum size of a prefix is 1024")


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _gone(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _rule(rule_id: str, prefix: str, days: int, legacy: bool = False) -> dict:
    rule = {"ID": rule_id, "Status": "Enabled", "Expiration": {"Days": days}}
    if legacy:
        rule["Prefix"] = prefix
    else:
        rule["Filter"] = {"Prefix": prefix}
    return rule


def _rules(s3, bucket: str) -> dict[str, tuple[str, int]]:
    answer = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    return {
        r["ID"]: (r.get("Filter", {}).get("Prefix", r.get("Prefix")), r["Expiration"]["Days"])
        for r in answer["Rules"]
    }


def _rules_once_equal(s3, bucket: str, want: dict, ctx) -> dict[str, tuple[str, int]]:
    """Reads the rules until they equal ``want``; a fresh configuration propagates eventually."""
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        try:
            seen = _rules(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            seen = {}
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A lifecycle rule prefix is bounded at 1024 UTF-8 bytes in both the Filter and the legacy
    rule-level Prefix, and a refused replacement leaves the bucket's stored rules untouched.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-lcpx-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # A configuration of legacy rules alone: S3 refuses a rule-level Prefix beside Filter rules.
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [_rule("legacy-edge", _LEGACY_AT_BOUND, 60, legacy=True)]},
    )
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket_lifecycle(Bucket=bucket), "NoSuchBucket"))
    legacy_stored = {"legacy-edge": (_LEGACY_AT_BOUND, 60)}
    seen = _rules_once_equal(s3, bucket, legacy_stored, ctx)
    widths = {k: len((v[0] or "").encode()) for k, v in seen.items()}
    assert seen == legacy_stored, (
        f"the legacy rules read back with prefix byte lengths {sorted(widths.items())!r}, "
        "expected only legacy-edge (60 days, 1024-byte rule-level prefix)"
    )

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": [_rule("short", "tmp/", 7), _rule("edge", _AT_BOUND, 30)]},
    )
    stored = {"short": ("tmp/", 7), "edge": (_AT_BOUND, 30)}
    before = _rules_once_equal(s3, bucket, stored, ctx)
    widths = {k: len((v[0] or "").encode()) for k, v in before.items()}
    assert before == stored, (
        f"the replacing rules read back with prefix byte lengths {sorted(widths.items())!r}, "
        "expected short (7 days) and edge (30 days, 1024-byte Filter prefix) in place of legacy-edge"
    )

    replacement = [_rule("short", "tmp/", 1), _rule("over", _PAST_BOUND, 2)]
    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": replacement}))
    assert got == _REFUSAL, f"a 1025-byte filter prefix answered {got!r}, expected {_REFUSAL!r}"

    legacy = [_rule("legacy", _PAST_BOUND, 3, legacy=True)]
    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": legacy}))
    assert got == _REFUSAL, f"a 1025-byte rule-level prefix answered {got!r}, expected {_REFUSAL!r}"

    after = _rules(s3, bucket)
    assert after == stored, (
        f"after two refused replacements the rules are {sorted(after.items())!r}, "
        "expected the stored short (7 days) and edge (30 days) rules"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
