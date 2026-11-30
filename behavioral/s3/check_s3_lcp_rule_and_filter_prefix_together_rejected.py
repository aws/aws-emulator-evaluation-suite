"""s3-lcp-rule-and-filter-prefix-together-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3-lcp-rule-and-filter-prefix-together-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]


#: The control configuration: valid, and the state the rejected PUT must leave untouched.
_CONTROL = [{'ID': 'control', 'Status': 'Enabled', 'Filter': {'Prefix': 'keep/'}, 'Expiration': {'Days': 30}}]

#: The ONE thing broken relative to a valid configuration.
_BAD = [{'ID': 'both', 'Status': 'Enabled', 'Prefix': 'x/', 'Filter': {'Prefix': 'x/'}, 'Expiration': {'Days': 3}}]

#: The exact message real AWS returns for every schema-invalid lifecycle document.
_MALFORMED_MSG = 'The XML you provided was not well-formed or did not validate against our published schema'


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule carrying BOTH the legacy top-level Prefix and a Filter is refused MalformedXML: the
    two forms are mutually exclusive, and the bucket's existing configuration survives the refusal.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    # Positive control: a valid configuration lands and settles, so the refusal below is about the
    # one broken field and not about the bucket or the API.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _rule_ids(r) == [x["ID"] for x in _CONTROL],
                      description=f"the control configuration on {bucket}")

    code, message = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": _BAD}))
    assert (code, message) == ("MalformedXML", _MALFORMED_MSG), (
        f"Rule.Prefix and Rule.Filter cannot both be present: expected "
        f"('MalformedXML', {_MALFORMED_MSG!r}), got {(code, message)!r}"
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
    """Delete every object version and delete marker, then the bucket; a failure raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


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
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
