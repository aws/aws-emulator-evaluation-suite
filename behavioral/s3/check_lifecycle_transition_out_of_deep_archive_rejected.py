"""lifecycle-transition-out-of-deep-archive-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-transition-out-of-deep-archive-rejected"
GROUP = "lifecycle-transitions"
SERVICES = ["s3"]


def _rule(rule_id: str, first: tuple, second: tuple) -> dict:
    return {
        "ID": rule_id,
        "Status": "Enabled",
        "Filter": {"Prefix": "cold/"},
        "Transitions": [
            {"Days": first[0], "StorageClass": first[1]},
            {"Days": second[0], "StorageClass": second[1]},
        ],
    }


_ACCEPTED = _rule("glacier-then-deep", (90, "GLACIER"), (365, "DEEP_ARCHIVE"))
_REFUSED = _rule("deep-then-glacier", (90, "DEEP_ARCHIVE"), (365, "GLACIER"))


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the configuration to be refused, but S3 accepted it: {out!r}")


def _open_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lcda-")
    req = {"Bucket": name}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(lambda: _close_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _close_bucket(s3, name: str) -> None:
    """The bucket holds no objects; delete it, treating only NoSuchBucket as already gone."""
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _shape(rules) -> list:
    return sorted(
        (r["ID"], tuple((t["Days"], t["StorageClass"]) for t in sorted(r["Transitions"], key=lambda t: t["Days"])))
        for r in rules
    )


def _read_until(ctx, s3, bucket: str, want: list) -> list:
    """Poll GetBucketLifecycleConfiguration until it returns `want`, within the check's time."""
    left = ctx.time_left()
    until = time.monotonic() + max(20.0, (120.0 if left is None else left - 60.0))
    seen = None
    while True:
        try:
            seen = _shape(s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            seen = None
        if seen == want or time.monotonic() >= until:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Lifecycle transitions only run down the storage-class waterfall: GLACIER then DEEP_ARCHIVE is
    accepted, while DEEP_ARCHIVE then GLACIER is refused with InvalidArgument and stores nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-transition-general-considerations.html
    """
    s3 = ctx.client("s3")
    bucket = _open_bucket(ctx, s3)

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [_ACCEPTED]})
    want = _shape([_ACCEPTED])
    got = _read_until(ctx, s3, bucket, want)
    assert got == want, f"the GLACIER -> DEEP_ARCHIVE rule read back as {got!r}, expected {want!r}"

    code, message = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_REFUSED]}))
    expected = (
        "'Days' in the 'Transition' action for StorageClass 'DEEP_ARCHIVE' for filter '(prefix=cold/)'"
        " must be greater than 'Days' in the 'Transition' action for StorageClass 'GLACIER'"
        " for filter '(prefix=cold/)'"
    )
    assert (code, message) == ("InvalidArgument", expected), (
        f"DEEP_ARCHIVE@90 -> GLACIER@365 answered {(code, message)!r}"
    )

    after = _shape(s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"])
    assert after == want, f"the refused configuration changed the stored rules to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
