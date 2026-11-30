"""s3-website-hosting-put-rejected-for-replace-key-and-replace-key-prefix-together."""

from __future__ import annotations

from behavioral_harness import tags


CHECK = "s3-website-hosting-put-rejected-for-replace-key-and-replace-key-prefix-together"
GROUP = "website-config-rejected"
SERVICES = ["s3"]

#: The exact message AWS returns with this refusal.
_REPLACE_KEY_MSG = "You can only define ReplaceKeyPrefix or ReplaceKey but not both."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A redirect naming both ReplaceKeyWith and ReplaceKeyPrefixWith is InvalidRequest.

    The two rewrite members are mutually exclusive, which the model does not encode; the refusal
    and the unchanged stored document are graded together.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")

    # Positive control: a valid configuration on the same bucket is accepted and reads back.
    s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    before = _website(s3, bucket)
    assert before == {"IndexDocument": {"Suffix": "index.html"}}, (
        f"the positive control's index-only configuration must read back exactly; got {before!r}"
    )

    bad = {"IndexDocument": {"Suffix": "index.html"}, "RoutingRules": [{"Redirect": {"ReplaceKeyWith": "a.html", "ReplaceKeyPrefixWith": "moved/"}}]}
    code, message = _error(lambda: s3.put_bucket_website(Bucket=bucket, WebsiteConfiguration=bad))
    assert code == "InvalidRequest", (
        f"PutBucketWebsite with both ReplaceKeyWith and ReplaceKeyPrefixWith must be refused with InvalidRequest; got {code!r} for {bad!r}"
    )
    assert message == _REPLACE_KEY_MSG, (
        f"the InvalidRequest refusal must carry the exact message {_REPLACE_KEY_MSG!r}; got {message!r}"
    )

    after = _website(s3, bucket)
    assert after == before, (
        f"the refused put must leave the stored configuration untouched; before {before!r}, "
        f"after {after!r}"
    )


# ===== helpers =====

def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the account's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _website(s3, bucket: str) -> dict:
    """GetBucketWebsite's body minus ResponseMetadata: which KEYS are present is part of the claim."""
    resp = s3.get_bucket_website(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises AssertionError on SUCCESS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error to read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
