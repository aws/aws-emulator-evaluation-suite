"""s3-website-hosting-put-rejected-for-fifty-one-routing-rules."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-for-fifty-one-routing-rules"
GROUP = "website-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Fifty routing rules are stored in order; a fifty-first is InvalidRequest and changes nothing.

    The limit of 50 is not in the model, so the boundary is only meaningful beside its control.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")
    rules = [{"Condition": {"KeyPrefixEquals": f"old{i:02d}/"},
              "Redirect": {"ReplaceKeyPrefixWith": f"new{i:02d}/"}} for i in range(51)]

    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "IndexDocument": {"Suffix": "index.html"}, "RoutingRules": rules[:50]})
    stored = _website(s3, bucket).get("RoutingRules") or []
    assert len(stored) == 50, f"the 50-rule control must store 50 rules; it stored {len(stored)}"
    assert stored == rules[:50], (
        f"the 50 rules must read back in declared order and unaltered; first mismatch at "
        f"{next((i for i, (a, b) in enumerate(zip(stored, rules)) if a != b), None)!r}"
    )

    error = _error_response(lambda: s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={
        "IndexDocument": {"Suffix": "index.html"}, "RoutingRules": rules}))
    assert error.get("Code") == "InvalidRequest", (
        f"51 routing rules must be refused with InvalidRequest; got {error!r}"
    )
    expected_message = (
        "51 routing rules provided, the number of routing rules in a website configuration "
        "is limited to 50."
    )
    assert error.get("Message") == expected_message, (
        f"expected the message {expected_message!r}, got {error.get('Message')!r}"
    )

    after = _website(s3, bucket).get("RoutingRules") or []
    assert after == rules[:50], (
        f"the refused 51-rule put must leave the 50 stored rules in place; {len(after)} rules remain"
    )


# ===== self-contained helpers =====

def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; a failed delete raises."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error_response(fn) -> dict:
    """The AWS Error dict (Code, Message) fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting what real AWS rejects is the strongest signal there is, so success is a
    failure with its own message rather than a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
