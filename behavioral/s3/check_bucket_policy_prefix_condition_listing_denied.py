"""bucket-policy-prefix-condition-listing-denied."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "bucket-policy-prefix-condition-listing-denied"
GROUP = "subdirectory-listing"
SERVICES = ["s3"]

#: Bounded wait for a bucket-policy change to take effect, in seconds. No API reports that a policy
#: is being enforced, so the effect itself is polled.
_POLICY_DEADLINE_S = 60.0


def _deny_private_listing(bucket: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyPrivateSubdirectoryListing", "Effect": "Deny", "Principal": "*",
        "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}",
        "Condition": {"StringLike": {"s3:prefix": "private/*"}}}]}


def _list_outcome(s3, bucket: str, prefix: str) -> tuple[str, str | None]:
    """('OK', None) when the delimited listing under prefix succeeds, else its (code, message)."""
    from botocore.exceptions import ClientError

    try:
        s3.list_objects_v2(Bucket=bucket, Prefix=prefix, Delimiter="/")
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    return "OK", None


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket-policy Deny on s3:ListBucket conditioned on s3:prefix blocks one subdirectory's
    listing and no other: the decision is computed from the request's own Prefix, not from the
    bucket as a whole.
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    for key in ("documents/sample.txt", "private/secret.txt"):
        s3.put_object(Bucket=bucket, Key=key, Body=b"Hello world!!.")
    assert _list_outcome(s3, bucket, "private/") == ("OK", None), (
        "with no policy the private listing must succeed"
    )

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(_deny_private_listing(bucket)))
    ctx.on_cleanup(lambda: ctx.client("s3").delete_bucket_policy(Bucket=bucket))
    expected_denied_message = (
        f"User: {caller_arn} is not authorized to perform: s3:ListBucket on resource: "
        f'"arn:aws:s3:::{bucket}" with an explicit deny in a resource-based policy'
    )
    code, message = _poll(lambda: _list_outcome(s3, bucket, "private/"), lambda c: c[0] != "OK",
                           timeout_s=_POLICY_DEADLINE_S, description="the prefix Deny takes effect")
    assert code == "AccessDenied", (
        f"listing under the denied prefix raised {code!r}, expected AccessDenied"
    )
    assert message == expected_denied_message, f"expected message {expected_denied_message!r}, got {message!r}"

    root = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    assert _prefixes(root) == ["documents/", "private/"], (
        f"positive control: the root listing is outside the condition and must still list both "
        f"subdirectories; got {_prefixes(root)!r}"
    )
    assert _list_outcome(s3, bucket, "documents/") == ("OK", None), (
        "positive control: a listing under documents/ does not match private/* and must succeed"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    repaired = _poll(lambda: _list_outcome(s3, bucket, "private/"), lambda c: c[0] == "OK",
                      timeout_s=_POLICY_DEADLINE_S, description="the private listing after the repair")
    assert repaired == ("OK", None), f"after deleting the policy the private listing raised {repaired!r}"


def _bucket(ctx, s3, prefix: str = "sim2real-scn-subdir-") -> str:
    """A fresh bucket under a sim2real name; its teardown is registered before anything is seeded."""
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 rejects an explicit LocationConstraint naming itself; every other region needs one.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(
        Bucket=name,
        Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"},
                            {"Key": "sim2real:check", "Value": CHECK}]},
    )
    return name


def _prefixes(resp: dict) -> list[str]:
    """The CommonPrefixes of one listing page, in the order the service returned them."""
    return [p["Prefix"] for p in resp.get("CommonPrefixes") or []]


def _keys(resp: dict) -> list[str]:
    """The object keys of one listing page, in the order the service returned them."""
    return [o["Key"] for o in resp.get("Contents") or []]


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail naming the last one."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete the bucket policy, every object version and delete marker, then the bucket."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    # a bucket holding only noncurrent versions still refuses DeleteBucket with BucketNotEmpty
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
