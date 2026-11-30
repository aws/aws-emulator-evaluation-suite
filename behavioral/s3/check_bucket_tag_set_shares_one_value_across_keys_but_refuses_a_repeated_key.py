"""bucket-tag-set-shares-one-value-across-keys-but-refuses-a-repeated-key."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-tag-set-shares-one-value-across-keys-but-refuses-a-repeated-key"
GROUP = "tagging"
SERVICES = ["s3"]

_SHARED = "harbor"
_FIRST = {"project": _SHARED, "cost-center": _SHARED, "stage": "blue"}
_SECOND = {"project": _SHARED, "owner": _SHARED}


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, shortened to what the run has left (never below 5 s)."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tag_map(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


def _await_tags(ctx, s3, bucket: str, want: dict) -> dict:
    """Read the bucket's tag set until it equals want; a different set at the deadline raises."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        try:
            seen = _tag_map(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchTagSet":
                raise
            seen = {}
        if seen == want:
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"bucket tag set is {seen!r}, expected {want!r}")
        time.sleep(1.0)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _as_tag_set(pairs) -> list:
    return [{"Key": k, "Value": v} for k, v in pairs]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket tag set may give several keys the same value, and that set reads back intact;
    only a repeated key is refused, leaving the stored tag set as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagval-")
    placement = {}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        placement = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _as_tag_set(_FIRST.items())})
    stored = _await_tags(ctx, s3, bucket, _FIRST)
    holders = sorted(k for k, v in stored.items() if v == _SHARED)
    assert holders == ["cost-center", "project"], (
        f"keys holding the shared value are {holders!r}, expected ['cost-center', 'project']"
    )

    repeated = _as_tag_set([("project", _SHARED), ("project", _SHARED)])
    got = _refusal(lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": repeated}))
    assert got == ("InvalidTag", "Cannot provide multiple Tags with the same key"), (
        f"a tag set repeating the key 'project' answered {got!r}"
    )
    after = _tag_map(s3, bucket)
    assert after == _FIRST, f"the refused tag set changed the stored set to {after!r}"

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _as_tag_set(_SECOND.items())})
    replaced = _await_tags(ctx, s3, bucket, _SECOND)
    assert set(replaced.values()) == {_SHARED}, (
        f"the two-key set sharing one value read back as {replaced!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
