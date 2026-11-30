"""s3-lcp-glacier-transition-before-onezone-ia-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-lcp-glacier-transition-before-onezone-ia-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]

_FILTER = {"Prefix": "tiered/"}

#: The control configuration: a valid warm -> cold order, ONEZONE_IA ahead of GLACIER.
_CONTROL = [{"ID": "onezone-then-glacier", "Status": "Enabled", "Filter": _FILTER,
             "Transitions": [{"StorageClass": "ONEZONE_IA", "Days": 30},
                              {"StorageClass": "GLACIER", "Days": 60}]}]

#: The ONE thing broken relative to the control: GLACIER scheduled before ONEZONE_IA.
_BAD = [{"ID": "glacier-then-onezone", "Status": "Enabled", "Filter": _FILTER,
         "Transitions": [{"StorageClass": "GLACIER", "Days": 30},
                          {"StorageClass": "ONEZONE_IA", "Days": 60}]}]

_BAD_MESSAGE = (
    "'Days' in the 'Transition' action for StorageClass 'GLACIER' for filter "
    "'(prefix=tiered/)' must be greater than 'Days' in the 'Transition' action for "
    "StorageClass 'ONEZONE_IA' for filter '(prefix=tiered/)'"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GLACIER transition scheduled before its ONEZONE_IA transition in one rule is InvalidArgument.

    The same ordering rule that pins STANDARD_IA ahead of GLACIER applies when ONEZONE_IA is the
    warm class, and the refused write leaves the bucket's existing configuration untouched.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    # Positive control: a valid configuration lands and settles, so the refusal below is about the
    # one broken field and not about the bucket or the API.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _rule_ids(r) == [x["ID"] for x in _CONTROL],
                      description=f"the control configuration on {bucket}")

    got = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _BAD}))
    assert got == ("InvalidArgument", _BAD_MESSAGE), (
        f"GLACIER@30 -> ONEZONE_IA@60 in one rule must be refused "
        f"{('InvalidArgument', _BAD_MESSAGE)!r}; got {got!r}"
    )

    # Effect absent: the refused write replaced nothing.
    after = _settled(lambda: _lifecycle(s3, bucket), _is_config,
                     description=f"the configuration on {bucket} after the refused write", streak=3)
    assert after["Rules"] == before["Rules"], (
        f"the refused PUT changed the bucket's rules from {before['Rules']!r} to {after['Rules']!r}"
    )


# ===== helpers (self-contained) =====


def _make_bucket(ctx, prefix: str = "sim2real-lcp-") -> str:
    """Create a tagged bucket under a minted name and register its teardown BEFORE anything else runs."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket REFUSES a LocationConstraint there; the bucket
    # is always created in ctx.region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    from botocore.exceptions import ClientError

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
    from botocore.exceptions import ClientError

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
    import time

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
    from botocore.exceptions import ClientError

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
