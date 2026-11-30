"""s3-oc-preferred-bucket-policy-requiring-bucket-owner-full-control-denies-puts-without-it."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-oc-preferred-bucket-policy-requiring-bucket-owner-full-control-denies-puts-without-it"
GROUP = "ownership-controls"
SERVICES = ["s3"]

#: Bucket policies propagate eventually; the refusal is polled for within this deadline.
_POLICY_DEADLINE_S = 120.0


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a BucketOwnerPreferred bucket, a policy denying PutObject unless s3:x-amz-acl is bucket-owner-full-control refuses a PUT without that ACL and admits it with.

    This is the documented way to make every uploader hand object ownership to the bucket owner.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3, "sim2real-oc-bofc-", ObjectOwnership="BucketOwnerPreferred")
    rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
    assert [r["ObjectOwnership"] for r in rules] == ["BucketOwnerPreferred"], (
        f"the bucket must carry the one BucketOwnerPreferred rule; got {rules!r}"
    )

    # Positive control before the policy: a PUT without an ACL is accepted.
    s3.put_object(Bucket=bucket, Key="uploads/before-policy", Body=b"before")

    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "RequireBucketOwnerFullControl",
        "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringNotEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
    }]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    key, got = _poll_refusal(lambda k: s3.put_object(Bucket=bucket, Key=k, Body=b"no-acl"))
    want = ("AccessDenied",
            f"User: {caller_arn} is not authorized to perform: s3:PutObject on resource: "
            f"\"arn:aws:s3:::{bucket}/{key}\" with an explicit deny in a resource-based policy")
    assert got == want, f"a PUT without the required ACL must be refused {want!r}; got {got!r}"

    absent = _error(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert absent == ("404", "Not Found"), (
        f"the refused PUT must store nothing; HeadObject on its key answered {absent!r}"
    )

    # Restore: the identical PUT carrying bucket-owner-full-control is admitted.
    s3.put_object(Bucket=bucket, Key=key, Body=b"no-acl", ACL="bucket-owner-full-control")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == b"no-acl", f"the admitted PUT must be readable; got {body!r}"
    acl = s3.get_object_acl(Bucket=bucket, Key=key)
    grants = [(g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]]
    assert grants == [(acl["Owner"]["ID"], "FULL_CONTROL")], (
        f"the admitted object must carry the bucket owner's FULL_CONTROL alone; got "
        f"{len(grants)} grant(s) {[p for _, p in grants]!r}, owner matched: "
        f"{[i == acl['Owner']['ID'] for i, _ in grants]!r}"
    )


def _poll_refusal(put, *, interval_s: float = 2.0) -> tuple[str, tuple]:
    """PUT a fresh key until one is refused; return (key, (code, message)). Fail at the deadline."""
    deadline = time.monotonic() + _POLICY_DEADLINE_S
    n = 0
    while True:
        key = f"uploads/no-acl-{n}"
        try:
            put(key)
        except ClientError as exc:
            return key, (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"PUTs without the ACL kept succeeding for {_POLICY_DEADLINE_S}s; the policy never took effect")
        n += 1
        time.sleep(interval_s)


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_bucket(ctx, s3, prefix: str, **create_kwargs) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket, **create_kwargs}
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
