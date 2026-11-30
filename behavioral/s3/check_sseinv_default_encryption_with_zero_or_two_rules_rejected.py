"""sseinv-default-encryption-with-zero-or-two-rules-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "sseinv-default-encryption-with-zero-or-two-rules-rejected"
GROUP = "default-encryption"
SERVICES = ["s3"]

#: The exact message real AWS returns for both cardinalities.
_MALFORMED_XML_MSG = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A default-encryption configuration must hold exactly one rule: zero or two is MalformedXML,
    and a refused put leaves the existing single rule in place.
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, ctx.unique_name("sim2real-sseinv-rules-"))
    _set_default(s3, bucket, "aws:kms")  # positive control: one rule is accepted
    before = _default_rule(s3, bucket)

    kms_rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}
    aes_rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    for rules in ([], [kms_rule, aes_rule]):
        code, message = _error(lambda r=rules: s3.put_bucket_encryption(
            Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": r}))
        assert code == "MalformedXML", (
            f"a configuration with {len(rules)} rules must be MalformedXML, got {code!r}"
        )
        assert message == _MALFORMED_XML_MSG, (
            f"a configuration with {len(rules)} rules must carry the exact message "
            f"{_MALFORMED_XML_MSG!r}; got {message!r}"
        )
    assert _default_rule(s3, bucket) == before, "a refused put changed the stored rule"


def _make_bucket(ctx, name: str, region: str | None = None) -> str:
    """Create a bucket in `region` (default: the target's) and register its teardown at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    kwargs = {"Bucket": name}
    # us-east-1 literal: the one region whose CreateBucket must carry NO LocationConstraint
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket;
    raise on any failure but NoSuchBucket."""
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


def _default_rule(s3, bucket: str) -> dict:
    """The bucket's single default-encryption rule, asserting there is exactly one."""
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"{bucket} reports {len(rules)} default-encryption rules: {rules!r}"
    return rules[0]


def _set_default(s3, bucket: str, algorithm: str, key_id: str | None = None,
                 bucket_key: bool | None = None) -> None:
    by_default = {"SSEAlgorithm": algorithm}
    if key_id is not None:
        by_default["KMSMasterKeyID"] = key_id
    rule = {"ApplyServerSideEncryptionByDefault": by_default}
    if bucket_key is not None:
        rule["BucketKeyEnabled"] = bucket_key
    s3.put_bucket_encryption(Bucket=bucket,
                             ServerSideEncryptionConfiguration={"Rules": [rule]})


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
