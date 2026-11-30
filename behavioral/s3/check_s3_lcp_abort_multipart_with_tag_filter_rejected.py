"""s3-lcp-abort-multipart-with-tag-filter-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-lcp-abort-multipart-with-tag-filter-rejected"
GROUP = "lifecycle-config"
SERVICES = ["s3"]


#: The control configuration: valid, and the state the rejected PUT must leave untouched.
_CONTROL = [{'ID': 'control', 'Status': 'Enabled', 'Filter': {'Prefix': 'keep/'}, 'Expiration': {'Days': 30}}]

#: A second rule that is independently valid on its own, submitted ALONGSIDE the broken one.
_ALSO_VALID = {'ID': 'also-valid', 'Status': 'Enabled', 'Filter': {'Prefix': 'other/'}, 'Expiration': {'Days': 10}}

#: The ONE thing broken relative to a valid configuration.
_BAD = {'ID': 'abort', 'Status': 'Enabled', 'Filter': {'Tag': {'Key': 'tier', 'Value': 'scratch'}}, 'AbortIncompleteMultipartUpload': {'DaysAfterInitiation': 7}}

_ERROR_MESSAGE = "AbortIncompleteMultipartUpload cannot be specified with Tags."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rule list mixing a valid rule with a Tag-filtered AbortIncompleteMultipartUpload rule is
    refused InvalidRequest as ONE unit: the valid rule submitted alongside the broken one never
    lands either, and the bucket's existing configuration survives untouched.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx)

    # Positive control: a valid configuration lands and settles, so the refusal below is about the
    # one broken rule and not about the bucket or the API.
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": _CONTROL})
    before = _settled(lambda: _lifecycle(s3, bucket),
                      lambda r: _rule_ids(r) == [x["ID"] for x in _CONTROL],
                      description=f"the control configuration on {bucket}")

    code, message = _error(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_ALSO_VALID, _BAD]}))
    assert (code, message) == ("InvalidRequest", _ERROR_MESSAGE), (
        f"a rule list mixing a valid rule with a Tag-filtered AbortIncompleteMultipartUpload rule: "
        f"expected ('InvalidRequest', {_ERROR_MESSAGE!r}), got {(code, message)!r}"
    )

    # Effect absent for BOTH submitted rules: not only the broken one's own refusal, but the
    # co-submitted valid rule that never gets a chance to land because the whole document is
    # validated as one unit before anything is stored.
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
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    if versioned:
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket; a failed delete raises."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises AssertionError when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
