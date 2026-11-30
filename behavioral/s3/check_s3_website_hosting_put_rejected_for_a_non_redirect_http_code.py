"""s3-website-hosting-put-rejected-for-a-non-redirect-http-code."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-for-a-non-redirect-http-code"
GROUP = "website-config-rejected"
SERVICES = ["s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A routing rule whose HttpRedirectCode is not a 3XX code is InvalidRequest.

    HttpRedirectCode is a free string in the model, so '200' is well-formed on the wire; the
    refusal must also leave the earlier configuration stored.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")

    # Positive control: a valid configuration on the same bucket is accepted and reads back.
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    before = _website(s3, bucket)
    assert before == {"IndexDocument": {"Suffix": "index.html"}}, (
        f"the positive control's index-only configuration must read back exactly; got {before!r}"
    )

    redirect_code = "200"
    bad = {"IndexDocument": {"Suffix": "index.html"}, "RoutingRules": [{"Redirect": {"HttpRedirectCode": redirect_code, "ReplaceKeyPrefixWith": "moved/"}}]}
    error = _error_response(lambda: s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=bad))
    assert error.get("Code") == "InvalidRequest", (
        f"PutBucketWebsite with HttpRedirectCode {redirect_code!r} must be refused with InvalidRequest; got {error!r} for {bad!r}"
    )
    expected_message = f"The provided HTTP redirect code ({redirect_code}) is not valid. Valid codes are 3XX except 300."
    assert error.get("Message") == expected_message, (
        f"expected the message {expected_message!r}, got {error.get('Message')!r}"
    )

    after = _website(s3, bucket)
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; before {before!r}, "
        f"after {after!r}"
    )


# ===== helpers (self-contained) =====

def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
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
