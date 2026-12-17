"""hosted-version-key-scoped-to-one-version-arn-rejects-the-next-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-key-scoped-to-one-version-arn-rejects-the-next-version"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_LABEL = {"sim2real": "hosted-version-context"}
_VERSION_CTX = "kms:EncryptionContext:aws:appconfig:hostedconfigurationversion:arn"
_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pend_deletion(kms, made: list) -> None:
    """Schedule deletion of the check's keys; one already pending is accepted only after a read."""
    errs = []
    for key_id in made:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                continue
            if (code == "KMSInvalidStateException"
                    and kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion"):
                continue
            errs.append(exc)
    if errs:
        raise errs[0]


def _versions_policy(root: str, version_arns: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Govern", "Effect": "Allow", "Principal": {"AWS": root},
             "NotAction": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
             "Resource": "*"},
            {"Sid": "ListedVersions", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {_VERSION_CTX: version_arns}}},
        ],
    })


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a stored version fails the check."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the version was stored as number {made.get('VersionNumber')!r}")


def _stored(ac, app: str, prof: str) -> list:
    numbers = []
    for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app, ConfigurationProfileId=prof):
        numbers.extend(item["VersionNumber"] for item in page["Items"])
    return sorted(numbers)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Hosted data keys carry aws:appconfig:hostedconfigurationversion:arn naming the version, so a
    key scoped to version 1 serves its reads and refuses to store version 2 until it names it.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    keys_made: list = []
    ctx.on_cleanup(lambda: _pend_deletion(kms, keys_made))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-verctx-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(app), f"application id {app!r} is not 4-7 lowercase letters or digits"
    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="settings", LocationUri="hosted", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(prof), f"profile id {prof!r} is not 4-7 lowercase letters or digits"

    prefix_arn = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
                  f"/configurationprofile/{prof}/hostedconfigurationversion")
    v1_arn, v2_arn = f"{prefix_arn}/1", f"{prefix_arn}/2"
    key = kms.create_key(Description="sim2real version-scoped key",
                         Policy=_versions_policy(root, [v1_arn]),
                         Tags=[{"TagKey": "sim2real", "TagValue": "version-scoped"}])["KeyMetadata"]["Arn"]
    keys_made.append(key)
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_ID_SHAPE.pattern}",
        key), f"the created key ARN {key!r} is not a key ARN in this account and Region"
    ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=prof, KmsKeyIdentifier=key)

    def store(body: bytes):
        return ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, Content=body, ContentType="text/plain")

    first = store(b"window=30\n")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1),
        "ResourceNotFoundException"))
    assert first["VersionNumber"] == 1, f"the first version was numbered {first['VersionNumber']!r}"
    readback = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1)["Content"].read()
    assert readback == b"window=30\n", f"version 1 decrypted to {readback!r}"

    code, msg = _refused(lambda: store(b"window=60\n"))
    assert code == "BadRequestException", f"version 2 was refused with {code!r}: {msg!r}"
    opening = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {key} "
               "because no resource-based policy allows the kms:GenerateDataKey action "
               "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ")
    closing = "; Proxy: null)"
    assert msg.startswith(opening) and msg.endswith(closing), f"refusal message was {msg!r}"
    assert _ID_SHAPE.fullmatch(msg[len(opening):-len(closing)]), f"refusal message was {msg!r}"

    held = _stored(ac, app, prof)
    assert held == [1], f"after the refusal the profile stores versions {held!r}"

    kms.put_key_policy(KeyId=key, PolicyName="default", Policy=_versions_policy(root, [v1_arn, v2_arn]))
    second = None
    for attempt in range(8):
        try:
            second = store(b"window=60\n")
            break
        except ClientError as exc:
            # A key policy change reaches KMS authorization shortly after PutKeyPolicy returns.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert second is not None, "the second version was never stored"
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=2),
        "ResourceNotFoundException"))
    assert second["VersionNumber"] == 2, (
        f"once the key named version 2 the store was numbered {second['VersionNumber']!r}")
    content = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=2)["Content"].read()
    assert content == b"window=60\n", f"version 2 decrypted to {content!r}"
    final = _stored(ac, app, prof)
    assert final == [1, 2], f"the profile stores versions {final!r}, expected [1, 2]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
