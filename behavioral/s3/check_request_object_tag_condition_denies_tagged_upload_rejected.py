"""request-object-tag-condition-denies-tagged-upload-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-object-tag-condition-denies-tagged-upload-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """What ``call`` is refused with, as (code, message); an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        e = exc.response.get("Error", {})
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"the request should have been refused, got {reply!r}")


def _clear_and_delete(s3, bucket: str) -> None:
    """Policy first, then each object, then the empty bucket."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": c["Key"]} for c in page.get("Contents", [])]
        if doomed:
            failures = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors", [])
            if failures:
                raise AssertionError(f"objects survived the bucket teardown: {failures[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _policy_in_force(ctx, request, cap_s: float = 30.0) -> None:
    """Repeat ``request(k)`` on throwaway keys until two consecutive answers are AccessDenied,
    which shows the bucket policy written just before is being enforced."""
    left = ctx.time_left()
    wait_cap = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    give_up = time.monotonic() + wait_cap
    run_of_denials, k, latest = 0, 0, None
    while run_of_denials < 2:
        k += 1
        try:
            latest = ("accepted", request(k))
            run_of_denials = 0
        except ClientError as exc:
            latest = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            run_of_denials = run_of_denials + 1 if latest[0] == "AccessDenied" else 0
        if run_of_denials < 2:
            if time.monotonic() > give_up:
                raise AssertionError(f"no enforced denial within {wait_cap:.0f}s, last {latest!r}")
            time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:PutObject when s3:RequestObjectTag/classification is restricted
    refuses an upload carrying that tag; another value and an untagged upload are stored.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/tagging-and-policies.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    bucket = ctx.unique_name("sim2real-behav-rqtg-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoRestrictedUploads",
            "Effect": "Deny",
            "Principal": {"AWS": ctx.account},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"s3:RequestObjectTag/classification": "restricted"}},
        }],
    }))
    _policy_in_force(ctx, lambda k: s3.put_object(
        Bucket=bucket, Key=f"warmup/{k}", Body=b"w", Tagging="classification=restricted"))

    key = "report.csv"
    got = _refused(lambda: s3.put_object(
        Bucket=bucket, Key=key, Body=b"a,b\n1,2\n", Tagging="classification=restricted&team=ops"))
    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
            f'"arn:aws:s3:::{bucket}/{key}" with an explicit deny in a resource-based policy')
    assert got == want, f"a restricted-tagged upload was answered {got!r}, expected {want!r}"
    gone = _refused(lambda: s3.head_object(Bucket=bucket, Key=key))
    assert gone[0] == "404", f"the refused upload left an object: {gone!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=b"a,b\n1,2\n", Tagging="classification=internal")
    tag_set = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert tag_set == [{"Key": "classification", "Value": "internal"}], (
        f"the allowed upload stored tags {tag_set!r}")
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == b"a,b\n1,2\n", f"the allowed upload reads back as {body!r}"

    s3.put_object(Bucket=bucket, Key="untagged.csv", Body=b"x\n")
    bare = s3.get_object_tagging(Bucket=bucket, Key="untagged.csv")["TagSet"]
    assert bare == [], f"an upload with no tagging header carries tags {bare!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
