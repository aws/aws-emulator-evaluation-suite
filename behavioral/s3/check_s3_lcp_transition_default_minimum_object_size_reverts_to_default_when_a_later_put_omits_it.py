"""s3-lcp-transition-default-minimum-object-size-reverts-to-default-when-a-later-put-omits-it."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lcp-transition-default-minimum-object-size-reverts-to-default-when-a-later-put-omits-it"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_RULES = [{"ID": "cold", "Status": "Enabled", "Filter": {"Prefix": "cold/"},
           "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}]}]

_DEFAULT = "all_storage_classes_128K"
_EXPLICIT = "varies_by_storage_class"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lifecycle PUT that omits TransitionDefaultMinimumObjectSize resets an earlier explicit value to the default.

    Each PUT replaces the whole configuration, header included, so the size rule is not carried over from the last write.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3, "sim2real-lcp-tdm-")

    put = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, TransitionDefaultMinimumObjectSize=_EXPLICIT,
        LifecycleConfiguration={"Rules": _RULES})
    assert put.get("TransitionDefaultMinimumObjectSize") == _EXPLICIT, (
        f"an explicit {_EXPLICIT} PUT answered {put.get('TransitionDefaultMinimumObjectSize')!r}"
    )
    _settled(lambda: _lifecycle(s3, bucket),
             lambda r: _is_config(r) and r.get("TransitionDefaultMinimumObjectSize") == _EXPLICIT,
             description=f"the explicit setting on {bucket}")

    # The same rules, with the header omitted: the stored value must fall back to the default.
    put = s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _RULES})
    assert put.get("TransitionDefaultMinimumObjectSize") == _DEFAULT, (
        f"a PUT omitting the header after an explicit {_EXPLICIT} answered "
        f"{put.get('TransitionDefaultMinimumObjectSize')!r}, expected the default {_DEFAULT!r}"
    )
    read = _settled(lambda: _lifecycle(s3, bucket),
                    lambda r: _is_config(r) and r.get("TransitionDefaultMinimumObjectSize") == _DEFAULT,
                    description=f"the reverted setting on {bucket}")
    assert read.get("TransitionDefaultMinimumObjectSize") == _DEFAULT, (
        f"GET reports {read.get('TransitionDefaultMinimumObjectSize')!r} after the header-less PUT, "
        f"expected {_DEFAULT!r}"
    )
    assert [r["ID"] for r in read["Rules"]] == ["cold"], (
        f"the rule set must be the re-put one; GET returned {read['Rules']!r}"
    )


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _settled(probe, predicate, *, description: str, timeout_s: float = 90.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` consecutive reads satisfy predicate; return the last read.

    Lifecycle reads shortly after a PUT can alternate between the new and an older value.
    """
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
