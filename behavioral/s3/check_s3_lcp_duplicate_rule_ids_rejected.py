"""s3-lcp-duplicate-rule-ids-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lcp-duplicate-rule-ids-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]


#: The control configuration: three distinct IDs, mixed action types and mixed Status.
_CONTROL = [
    {'ID': 'a-transition', 'Status': 'Enabled', 'Filter': {'Prefix': 'a/'},
     'Transitions': [{'Days': 30, 'StorageClass': 'GLACIER'}]},
    {'ID': 'b-expire', 'Status': 'Enabled', 'Filter': {'Prefix': 'b/'}, 'Expiration': {'Days': 10}},
    {'ID': 'c-paused', 'Status': 'Disabled', 'Filter': {'Prefix': 'c/'}, 'Expiration': {'Days': 5}},
]

#: The ONE thing broken relative to the control: the Disabled rule's ID collides with the first,
#: Enabled rule two slots away -- not its neighbour, and not matched on action type or Status.
_BAD = [
    {'ID': 'a-transition', 'Status': 'Enabled', 'Filter': {'Prefix': 'a/'},
     'Transitions': [{'Days': 30, 'StorageClass': 'GLACIER'}]},
    {'ID': 'b-expire', 'Status': 'Enabled', 'Filter': {'Prefix': 'b/'}, 'Expiration': {'Days': 10}},
    {'ID': 'a-transition', 'Status': 'Disabled', 'Filter': {'Prefix': 'c/'}, 'Expiration': {'Days': 5}},
]

_BAD_MESSAGE = "Rule ID must be unique. Found same ID for more than one rule"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Disabled rule reusing a non-adjacent Enabled rule's ID is refused InvalidArgument with the
    exact message, and the bucket's existing three-rule configuration survives the refused write.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    # Positive control: a valid three-rule configuration lands and settles, so the refusal below
    # is about the one reused ID and not about the bucket, the rule count or the API.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _rule_ids(r) == [x["ID"] for x in _CONTROL],
                      description=f"the control configuration on {bucket}")

    got = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _BAD}))
    assert got == ("InvalidArgument", _BAD_MESSAGE), (
        f"a disabled rule reusing an earlier enabled rule's ID two slots away must be refused: "
        f"expected {('InvalidArgument', _BAD_MESSAGE)!r}, got {got!r}"
    )

    # Effect absent: the refused write replaced nothing.
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused write", streak=3)
    assert after["Rules"] == before["Rules"], (
        f"the refused PUT changed the bucket's rules from {before['Rules']!r} to {after['Rules']!r}"
    )


def _make_bucket(ctx, prefix: str = "sim2real-lcp-", *, versioned: bool = False) -> str:
    """Create a bucket under a minted name and register its teardown BEFORE anything else runs."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket REFUSES a LocationConstraint there; the bucket
    # is always created in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    s3 = ctx.client("s3")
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
    """Poll until `streak` CONSECUTIVE reads satisfy predicate; return the last read.

    A bucket's lifecycle configuration is eventually consistent, and not monotonically: measured on
    real AWS, reads taken in the seconds after a PUT or a DELETE alternate between the new value and
    an OLDER one (one read after a delete returned the configuration from two PUTs earlier). A
    single matching read is therefore not convergence; a run of them is.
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


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
