"""bucket-tagging-set-natively-found-by-get-resources-value-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-tagging-set-natively-found-by-get-resources-value-filter"
GROUP = "tagging-discovery"
SERVICES = ["resourcegroupstaggingapi", "s3"]

_KEY = "inventory-slot"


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


def _make_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    return name


def _tag_set(pairs) -> set:
    return {(t["Key"], t["Value"]) for t in pairs}


def _matches(rgt, values: list) -> tuple[int, dict]:
    """Every s3:bucket mapping whose ``_KEY`` tag holds one of ``values``, by ARN."""
    found: dict = {}
    status = 0
    token = ""
    while True:
        page = rgt.get_resources(
            ResourceTypeFilters=["s3:bucket"],
            TagFilters=[{"Key": _KEY, "Values": values}],
            PaginationToken=token,
        )
        status = page["ResponseMetadata"]["HTTPStatusCode"]
        for m in page["ResourceTagMappingList"]:
            found[m["ResourceARN"]] = _tag_set(m["Tags"])
        token = page.get("PaginationToken") or ""
        if not token:
            return status, found


def _poll(rgt, values: list, want: dict, budget_s: float) -> tuple[float, int, dict]:
    """Poll until the filtered listing equals ``want``; raise quoting the last answer otherwise."""
    start = time.monotonic()
    while True:
        status, found = _matches(rgt, values)
        if found == want:
            return time.monotonic() - start, status, found
        if time.monotonic() - start > budget_s:
            raise AssertionError(
                f"GetResources for {_KEY}={values!r} never answered {want!r} "
                f"within {budget_s:.0f}s; last answer {found!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A tag set written with S3 PutBucketTagging is found by GetResources filtered on s3:bucket
    and that tag's value: exactly that bucket's ARN with its full tag list, and not a bucket
    whose same key holds another value.
    """
    s3 = ctx.client("s3")
    rgt = ctx.client("resourcegroupstaggingapi")

    target = _make_bucket(ctx, s3, "sim2real-xsvc-inv-")
    twin = _make_bucket(ctx, s3, "sim2real-xsvc-inv-")
    target_value = ctx.unique_name("slot-")
    twin_value = ctx.unique_name("slot-")
    assert target_value != twin_value, "two generated tag values collided"

    target_tags = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": _KEY, "Value": target_value},
        {"Key": "tier", "Value": "bronze"},
    ]
    twin_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": _KEY, "Value": twin_value}]
    s3.put_bucket_tagging(Bucket=target, Tagging={"TagSet": target_tags})
    s3.put_bucket_tagging(Bucket=twin, Tagging={"TagSet": twin_tags})

    native = _tag_set(s3.get_bucket_tagging(Bucket=target)["TagSet"])
    assert native == _tag_set(target_tags), f"GetBucketTagging returned {sorted(native)!r}"

    target_arn = f"arn:aws:s3:::{target}"
    twin_arn = f"arn:aws:s3:::{twin}"
    budget = max(60.0, (ctx.time_left() or 300.0) - 90.0)

    delay, status, found = _poll(rgt, [target_value], {target_arn: _tag_set(target_tags)}, budget)
    print(f"bucket tags visible through GetResources after {delay:.1f}s")
    assert status == 200, f"GetResources answered HTTP {status!r}"
    assert list(found) == [target_arn], f"filter on the bucket's value returned {sorted(found)!r}"
    assert found[target_arn] == _tag_set(target_tags), (
        f"GetResources listed tags {sorted(found[target_arn])!r}, "
        f"expected the full set {sorted(_tag_set(target_tags))!r}"
    )

    # The twin shares the key, so its own value must find it: the exclusion above is the filter.
    _, _, twin_found = _poll(rgt, [twin_value], {twin_arn: _tag_set(twin_tags)}, budget)
    assert twin_arn not in _matches(rgt, [target_value])[1], (
        "the bucket whose key holds another value matched the target's value filter"
    )
    union = _matches(rgt, [target_value, twin_value])[1]
    assert set(union) == {target_arn, twin_arn}, (
        f"a two-value filter returned {len(union)} bucket(s), expected both: {sorted(union)!r}"
    )
    assert twin_found[twin_arn] == _tag_set(twin_tags), f"twin tags were {twin_found!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
