"""security-configuration-ebs-encryption-with-custom-key-provider-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-ebs-encryption-with-custom-key-provider-rejected"
GROUP = "security-configurations"
SERVICES = ["emr"]

PROVIDER_JAR = "providers/disk-keys.jar"
PROVIDER_CLASS = "com.example.DiskKeyProvider"


def _ebs_document(provider):
    """At-rest encryption of local disks and EBS volumes with the given key provider."""
    disk = dict(provider, EnableEbsEncryption=True)
    return json.dumps({"EncryptionConfiguration": {
        "EnableInTransitEncryption": False,
        "EnableAtRestEncryption": True,
        "AtRestEncryptionConfiguration": {"LocalDiskEncryptionConfiguration": disk},
    }})


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _retire_key(kms, key_id):
    """Schedule the key for deletion; an already-pending key is accepted only after a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _read_back(emr, name):
    """DescribeSecurityConfiguration, retried a bounded number of times while the new name is unseen."""
    for attempt in range(10):
        try:
            return emr.describe_security_configuration(Name=name)
        except ClientError as exc:
            err = exc.response["Error"]
            unseen = err["Message"] == f'Security configuration with name "{name}" does not exist.'
            if not unseen or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    return None


def _delete_config(emr, name):
    try:
        emr.delete_security_configuration(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException"
                and err["Message"] == f'Security configuration with name "{name}" does not exist.'):
            raise


def _drop_bucket(s3, bucket):
    try:
        s3.delete_object(Bucket=bucket, Key=PROVIDER_JAR)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecurityConfiguration refuses EBS encryption under a Custom local-disk key provider,
    since EBS encryption needs AwsKms, and stores nothing; with an AwsKms key it is stored.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr, kms, s3 = ctx.client("emr"), ctx.client("kms"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-secconf-ebs-").lower()
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that takes none.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_object(Bucket=bucket, Key=PROVIDER_JAR, Body=b"PK\x05\x06" + b"\x00" * 18)

    key_arn = kms.create_key(
        Description="sim2real EBS encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    key_shape = (rf"arn:aws:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key_arn), f"CreateKey returned the ARN {key_arn!r}"

    name = ctx.unique_name("sim2real-secconf-ebs-")
    ctx.on_cleanup(lambda n=name: _delete_config(emr, n))

    custom = {"EncryptionKeyProviderType": "Custom", "S3Object": f"s3://{bucket}/{PROVIDER_JAR}",
              "EncryptionKeyProviderClass": PROVIDER_CLASS}
    code, message = _refusal(lambda: emr.create_security_configuration(
        Name=name, SecurityConfiguration=_ebs_document(custom)))
    assert code == "InvalidRequestException", f"EBS encryption under Custom was refused with {code!r}"
    want = ("Invalid security configuration; EncryptionKeyProviderType is required to be set to "
            "AWS KMS when EnableEbsEncryption is enabled.")
    assert message == want, f"expected the message {want!r}, got {message!r}"

    code, message = _refusal(lambda: emr.describe_security_configuration(Name=name))
    assert (code, message) == (
        "InvalidRequestException", f'Security configuration with name "{name}" does not exist.'
    ), f"after the refused create, DescribeSecurityConfiguration answered {code!r}: {message!r}"

    created = emr.create_security_configuration(
        Name=name, SecurityConfiguration=_ebs_document(
            {"EncryptionKeyProviderType": "AwsKms", "AwsKmsKey": key_arn}))
    assert created["Name"] == name, f"CreateSecurityConfiguration named {created['Name']!r}"

    stored = _read_back(emr, name)
    disk = json.loads(stored["SecurityConfiguration"])["EncryptionConfiguration"][
        "AtRestEncryptionConfiguration"]["LocalDiskEncryptionConfiguration"]
    assert disk.get("EnableEbsEncryption") is True, (
        f"the stored provider carries EnableEbsEncryption={disk.get('EnableEbsEncryption')!r}")
    assert disk.get("EncryptionKeyProviderType") == "AwsKms" and disk.get("AwsKmsKey") == key_arn, (
        f"the stored provider is {disk.get('EncryptionKeyProviderType')!r} with members {sorted(disk)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
