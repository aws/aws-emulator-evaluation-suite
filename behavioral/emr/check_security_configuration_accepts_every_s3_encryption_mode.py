"""security-configuration-accepts-every-s3-encryption-mode."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-accepts-every-s3-encryption-mode"
GROUP = "security-configuration"
SERVICES = ["emr"]

LABEL = [{"Key": "sim2real", "Value": CHECK}]
PROVIDER_CLASS = "com.example.emr.CheckMaterialsProvider"
PROVIDER_KEY = "providers/materials-provider.jar"


def _gone(fn, *codes):
    """A cleanup step where only the resource's own not-found codes count as already deleted."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _retire_key(kms, key_id):
    """Schedule the check's key for deletion; a key already pending deletion is accepted."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if exc.response["Error"]["Code"] != "KMSInvalidStateException" or state != "PendingDeletion":
            raise


def _s3_settings(mode, key_arn, provider_uri):
    if mode in ("SSE-KMS", "CSE-KMS"):
        return {"EncryptionMode": mode, "AwsKmsKey": key_arn}
    if mode == "CSE-Custom":
        return {"EncryptionMode": mode, "S3Object": provider_uri,
                "EncryptionKeyProviderClass": PROVIDER_CLASS}
    return {"EncryptionMode": mode}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSecurityConfiguration accepts each S3 EncryptionMode, SSE-S3, SSE-KMS, CSE-KMS and
    CSE-Custom; DescribeSecurityConfiguration returns each mode with its key settings as sent.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")

    key = kms.create_key(Description=f"sim2real {CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda: _retire_key(kms, key["KeyId"]))
    key_arn = rf"arn:aws:kms:{re.escape(ctx.region)}:\d{{12}}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(key_arn, key["Arn"]), (
        f"CreateKey must return a key ARN in {ctx.region}, got one of length {len(key['Arn'])}")
    assert key["Arn"].endswith("/" + key["KeyId"]), "the key ARN must end with its KeyId"
    bucket = ctx.unique_name("sim2real-emr-provider").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": LABEL})
    s3.put_object(Bucket=bucket, Key=PROVIDER_KEY, Body=b"PK\x05\x06" + b"\x00" * 18)
    ctx.on_cleanup(_gone(lambda: s3.delete_object(Bucket=bucket, Key=PROVIDER_KEY), "NoSuchKey"))
    provider_uri = f"s3://{bucket}/{PROVIDER_KEY}"

    sent = {}
    for mode in ("SSE-S3", "SSE-KMS", "CSE-KMS", "CSE-Custom"):
        name = ctx.unique_name(f"sim2real-{mode.lower()}")
        settings = _s3_settings(mode, key["Arn"], provider_uri)
        body = {"EncryptionConfiguration": {
            "EnableInTransitEncryption": False, "EnableAtRestEncryption": True,
            "AtRestEncryptionConfiguration": {"S3EncryptionConfiguration": settings}}}
        made = emr.create_security_configuration(Name=name, SecurityConfiguration=json.dumps(body))
        ctx.on_cleanup(_gone(lambda n=name: emr.delete_security_configuration(Name=n),
                             "InvalidRequestException"))
        assert made["Name"] == name, f"create answered for another name: {made['Name']!r}"
        sent[name] = settings

    for name, settings in sent.items():
        stored = json.loads(emr.describe_security_configuration(Name=name)["SecurityConfiguration"])
        s3_part = stored["EncryptionConfiguration"]["AtRestEncryptionConfiguration"][
            "S3EncryptionConfiguration"]
        assert s3_part == settings, (
            f"{settings['EncryptionMode']} must be stored as sent: {settings!r} -> {s3_part!r}")

    listed = {c["Name"] for page in emr.get_paginator("list_security_configurations").paginate()
              for c in page["SecurityConfigurations"] if c["Name"] in sent}
    assert listed == set(sent), f"ListSecurityConfigurations shows {len(listed)} of the 4 created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
