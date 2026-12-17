"""security-configuration-cse-custom-without-provider-class-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-cse-custom-without-provider-class-rejected"
GROUP = "security-configuration"
SERVICES = ["emr"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]
PROVIDER_CLASS = "com.example.emr.RefusalMaterialsProvider"
PROVIDER_KEY = "jars/custom-provider.jar"


def _gone(fn, *codes):
    """A cleanup step where only the resource's own not-found codes count as already deleted."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` must raise; an acceptance fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was due: {answer!r}")


def _body(s3_settings):
    return json.dumps({"EncryptionConfiguration": {
        "EnableInTransitEncryption": False, "EnableAtRestEncryption": True,
        "AtRestEncryptionConfiguration": {"S3EncryptionConfiguration": s3_settings}}})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecurityConfiguration refuses CSE-Custom S3 encryption that names no
    EncryptionKeyProviderClass and stores nothing; the same settings with the class are accepted.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-emr-cse").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": LABEL})
    s3.put_object(Bucket=bucket, Key=PROVIDER_KEY, Body=b"PK\x05\x06" + b"\x00" * 18)
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key=PROVIDER_KEY), "NoSuchKey"))
    complete = {"EncryptionMode": "CSE-Custom", "S3Object": f"s3://{bucket}/{PROVIDER_KEY}",
                "EncryptionKeyProviderClass": PROVIDER_CLASS}
    partial = {k: v for k, v in complete.items() if k != "EncryptionKeyProviderClass"}

    refused = ctx.unique_name("sim2real-cse-noclass")
    # Registered first: a target that wrongly accepts the request still has it deleted.
    ctx.on_cleanup(_gone(lambda: emr.delete_security_configuration(Name=refused),
                         "InvalidRequestException"))
    got = _refusal(lambda: emr.create_security_configuration(
        Name=refused, SecurityConfiguration=_body(partial)))
    assert got == (
        "InvalidRequestException",
        "Invalid security configuration; S3Object and EncryptionKeyProviderClass are required for "
        "'CSE-Custom' EncryptionMode."), (
        f"CSE-Custom without a provider class must be refused, got {got!r}")
    absent = _refusal(lambda: emr.describe_security_configuration(Name=refused))
    assert absent == ("InvalidRequestException",
                      f'Security configuration with name "{refused}" does not exist.'), (
        f"the refused configuration must not exist, describe answered {absent!r}")

    accepted = ctx.unique_name("sim2real-cse-class")
    emr.create_security_configuration(Name=accepted, SecurityConfiguration=_body(complete))
    ctx.on_cleanup(_gone(lambda: emr.delete_security_configuration(Name=accepted),
                         "InvalidRequestException"))
    stored = json.loads(emr.describe_security_configuration(Name=accepted)["SecurityConfiguration"])
    s3_part = stored["EncryptionConfiguration"]["AtRestEncryptionConfiguration"][
        "S3EncryptionConfiguration"]
    assert s3_part == complete, f"the complete settings must be stored as sent, got {s3_part!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
