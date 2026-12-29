"""security-configuration-local-disk-kms-without-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-configuration-local-disk-kms-without-key-rejected"
GROUP = "security-configurations"
SERVICES = ["emr"]


def _local_disk_document(key_arn=None):
    """At-rest encryption of local disks only, with the AwsKms key provider."""
    provider = {"EncryptionKeyProviderType": "AwsKms"}
    if key_arn is not None:
        provider["AwsKmsKey"] = key_arn
    return json.dumps({"EncryptionConfiguration": {
        "EnableInTransitEncryption": False,
        "EnableAtRestEncryption": True,
        "AtRestEncryptionConfiguration": {"LocalDiskEncryptionConfiguration": provider},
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSecurityConfiguration refuses local-disk encryption with the AwsKms provider and no
    AwsKmsKey, and stores nothing under the name; the same document naming a key is stored.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr, kms = ctx.client("emr"), ctx.client("kms")
    key_arn = kms.create_key(
        Description="sim2real local-disk encryption key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    key_shape = (rf"arn:aws:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key_arn), f"CreateKey returned the ARN {key_arn!r}"
    name = ctx.unique_name("sim2real-secconf-disk-")
    ctx.on_cleanup(lambda n=name: _delete_config(emr, n))

    code, message = _refusal(lambda: emr.create_security_configuration(
        Name=name, SecurityConfiguration=_local_disk_document()))
    assert code == "InvalidRequestException", f"a key-less AwsKms provider was refused with {code!r}"
    want = "Invalid security configuration; AwsKmsKey is required for 'AwsKms' LocalDiskEncryptionConfiguration."
    assert message == want, f"expected the message {want!r}, got {message!r}"

    code, message = _refusal(lambda: emr.describe_security_configuration(Name=name))
    assert (code, message) == (
        "InvalidRequestException", f'Security configuration with name "{name}" does not exist.'
    ), f"after the refused create, DescribeSecurityConfiguration answered {code!r}: {message!r}"

    created = emr.create_security_configuration(
        Name=name, SecurityConfiguration=_local_disk_document(key_arn))
    assert created["Name"] == name, f"CreateSecurityConfiguration named {created['Name']!r}"

    stored = _read_back(emr, name)
    disk = json.loads(stored["SecurityConfiguration"])["EncryptionConfiguration"][
        "AtRestEncryptionConfiguration"]["LocalDiskEncryptionConfiguration"]
    assert disk == {"EncryptionKeyProviderType": "AwsKms", "AwsKmsKey": key_arn}, (
        f"the stored local-disk provider has the members {sorted(disk)!r}, "
        f"provider {disk.get('EncryptionKeyProviderType')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
