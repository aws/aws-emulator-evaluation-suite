"""hosted-versions-decrypt-under-the-key-each-was-written-with."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-versions-decrypt-under-the-key-each-was-written-with"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_LABEL = {"sim2real": "hosted-versions-decrypt-per-key"}
_CTX_KEY = "kms:EncryptionContext:aws:appconfig:hostedconfigurationversion:arn"
_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already-pending key counts only once a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _retire_keys(kms, keys: list) -> None:
    """Retire every key the check made, after everything that used them is gone."""
    failures = []
    for key_id in keys:
        try:
            _retire_key(kms, key_id)
        except ClientError as exc:
            failures.append(exc)
    if failures:
        raise failures[0]


def _version_scoped_policy(root: str, version_arn: str) -> str:
    """Key management for the account; data-key use only for one hosted version's context."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Manage", "Effect": "Allow", "Principal": {"AWS": root},
             "NotAction": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
             "Resource": "*"},
            {"Sid": "OneVersion", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {_CTX_KEY: version_arn}}},
        ],
    })


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """After a profile moves to a second key, each hosted version still decrypts under the key
    that wrote it; the first key, scoped to version 1's encryption context, refuses version 2.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    key_arn_form = rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"

    keys: list = []
    ctx.on_cleanup(lambda: _retire_keys(kms, keys))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-rekey-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(app), f"application id {app!r} is not 4-7 lowercase letters or digits"
    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="rekeyed", LocationUri="hosted", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(prof), f"profile id {prof!r} is not 4-7 lowercase letters or digits"

    base = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
    first_arn = f"{base}/configurationprofile/{prof}/hostedconfigurationversion/1"
    second_arn = f"{base}/configurationprofile/{prof}/hostedconfigurationversion/2"

    key_one = kms.create_key(
        Description="sim2real hosted version one", Policy=_version_scoped_policy(root, first_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": "rekey-one"}])["KeyMetadata"]["Arn"]
    keys.append(key_one)
    assert re.fullmatch(key_arn_form, key_one), f"the first key ARN {key_one!r} is not a key ARN here"
    key_two = kms.create_key(
        Description="sim2real hosted version two", Policy=_version_scoped_policy(root, second_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": "rekey-two"}])["KeyMetadata"]["Arn"]
    keys.append(key_two)
    assert re.fullmatch(key_arn_form, key_two), f"the second key ARN {key_two!r} is not a key ARN here"
    assert key_two != key_one, "two create_key calls returned the same key ARN"

    ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=prof, KmsKeyIdentifier=key_one)
    one = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof,
        Content=b'{"tier": "bronze"}', ContentType="application/json")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1),
        "ResourceNotFoundException"))
    assert one["VersionNumber"] == 1, f"first hosted version number was {one['VersionNumber']!r}"
    assert one.get("KmsKeyArn") == key_one, (
        f"version 1 reported key {one.get('KmsKeyArn')!r}, not the profile's first key")

    def store_second():
        return ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof,
            Content=b'{"tier": "silver"}', ContentType="application/json")

    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=2),
        "ResourceNotFoundException"))
    try:
        early = store_second()
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(
            f"the first key stored a version numbered {early.get('VersionNumber')!r} outside its context")
    opening = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {key_one} "
               "because no resource-based policy allows the kms:GenerateDataKey action "
               "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ")
    closing = "; Proxy: null)"
    assert code == "BadRequestException", f"version 2 under the first key was refused with {code!r}: {msg!r}"
    assert msg.startswith(opening) and msg.endswith(closing), (
        f"version 2 under the first key was refused with message {msg!r}")
    assert re.fullmatch(_UUID, msg[len(opening):-len(closing)]), (
        f"version 2 under the first key was refused with message {msg!r}")
    held = [item["VersionNumber"] for item in ac.list_hosted_configuration_versions(
        ApplicationId=app, ConfigurationProfileId=prof)["Items"]]
    assert held == [1], f"after the refusal the profile holds versions {held!r}"

    moved = ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=prof, KmsKeyIdentifier=key_two)
    assert moved.get("KmsKeyArn") == key_two, (
        f"the profile reported key {moved.get('KmsKeyArn')!r} after moving to the second key")
    two = store_second()
    assert two["VersionNumber"] == 2, f"second hosted version number was {two['VersionNumber']!r}"
    assert two.get("KmsKeyArn") == key_two, (
        f"version 2 reported key {two.get('KmsKeyArn')!r}, not the profile's second key")

    read_one = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1)
    body_one = read_one["Content"].read()
    assert body_one == b'{"tier": "bronze"}', f"version 1 decrypted to {body_one!r}"
    assert read_one.get("KmsKeyArn") == key_one, (
        f"version 1 now reports key {read_one.get('KmsKeyArn')!r}; it was written under the first")

    read_two = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=2)
    body_two = read_two["Content"].read()
    assert body_two == b'{"tier": "silver"}', f"version 2 decrypted to {body_two!r}"
    assert read_two.get("KmsKeyArn") == key_two, (
        f"version 2 reports key {read_two.get('KmsKeyArn')!r}, not the second key")

    listed = {}
    for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app, ConfigurationProfileId=prof):
        for item in page["Items"]:
            listed[item["VersionNumber"]] = item.get("KmsKeyArn")
    assert listed == {1: key_one, 2: key_two}, (
        f"the version list paired {len(listed)} version(s) with keys other than the writing keys: "
        f"{sorted((n, k == key_one, k == key_two) for n, k in listed.items())!r}")

    profile = ac.get_configuration_profile(ApplicationId=app, ConfigurationProfileId=prof)
    assert profile.get("KmsKeyArn") == key_two, (
        f"the profile reads back key {profile.get('KmsKeyArn')!r}, not the second key")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
