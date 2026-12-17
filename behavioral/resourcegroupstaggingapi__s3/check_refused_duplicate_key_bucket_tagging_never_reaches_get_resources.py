"""refused-duplicate-key-bucket-tagging-never-reaches-get-resources."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-duplicate-key-bucket-tagging-never-reaches-get-resources"
GROUP = "tagging-discovery"
SERVICES = ["resourcegroupstaggingapi", "s3"]

_KEY = "batch-label"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _pairs(tag_list) -> set:
    return {(t["Key"], t["Value"]) for t in tag_list}


def _listed(rgt, value: str) -> dict:
    """s3:bucket mappings whose ``_KEY`` tag equals ``value``, ARN to tag pairs, every page."""
    out: dict = {}
    for page in rgt.get_paginator("get_resources").paginate(
        ResourceTypeFilters=["s3:bucket"], TagFilters=[{"Key": _KEY, "Values": [value]}]
    ):
        for m in page["ResourceTagMappingList"]:
            out[m["ResourceARN"]] = _pairs(m["Tags"])
    return out


def _until(rgt, value: str, want: dict, budget_s: float) -> float:
    """Seconds until the listing for ``value`` equals ``want``; raises with the last answer."""
    start = time.monotonic()
    while True:
        seen = _listed(rgt, value)
        if seen == want:
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(
                f"listing for {_KEY}={value!r} never became {want!r} in {budget_s:.0f}s: {seen!r}"
            )
        time.sleep(2)


def _absent_for(observe, latency_s: float, *, floor_s: float = 10.0) -> dict:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: dict = {}
    while True:
        seen.update(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketTagging naming one key twice is refused with InvalidTag, and GetResources keeps
    listing the bucket's earlier tag set and never the refused value; the same set with distinct
    keys is accepted and found.
    """
    s3 = ctx.client("s3")
    rgt = ctx.client("resourcegroupstaggingapi")

    bucket = ctx.unique_name("sim2real-xsvc-dup-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    arn = f"arn:aws:s3:::{bucket}"
    budget = max(60.0, (ctx.time_left() or 300.0) - 90.0)

    first = ctx.unique_name("first-")
    original = [{"Key": "sim2real", "Value": CHECK}, {"Key": _KEY, "Value": first}]
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": original})
    latency = _until(rgt, first, {arn: _pairs(original)}, budget)

    refused_value = ctx.unique_name("refused-")
    duplicated = original[:1] + [
        {"Key": _KEY, "Value": refused_value},
        {"Key": _KEY, "Value": ctx.unique_name("other-")},
    ]
    got = _refusal(
        lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": duplicated})
    )
    assert got == ("InvalidTag", "Cannot provide multiple Tags with the same key"), (
        f"a tag set naming {_KEY!r} twice was refused with {got!r}"
    )

    native = _pairs(s3.get_bucket_tagging(Bucket=bucket)["TagSet"])
    assert native == _pairs(original), f"the refused write changed the bucket's tags: {native!r}"
    leaked = _absent_for(lambda: _listed(rgt, refused_value), latency)
    assert leaked == {}, f"the refused value reached GetResources: {leaked!r}"
    kept = _listed(rgt, first)
    assert kept == {arn: _pairs(original)}, f"the earlier tag set no longer lists as it was: {kept!r}"

    accepted = original[:1] + [
        {"Key": _KEY, "Value": refused_value},
        {"Key": "batch-label-alt", "Value": ctx.unique_name("other-")},
    ]
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": accepted})
    _until(rgt, refused_value, {arn: _pairs(accepted)}, budget)
    _until(rgt, first, {}, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
