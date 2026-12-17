"""hosted-versions-keep-the-kms-key-they-were-stored-under."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-versions-keep-the-kms-key-they-were-stored-under"
GROUP = "encryption"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "kms-key-switch"}
_ID = r"[a-z0-9]{4,7}"


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retire_key(kms, key_id):
    """Schedule the key for deletion; an already pending key is accepted only once read as such."""

    def call() -> None:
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

    return call


def _new_key(ctx, kms, purpose):
    meta = kms.create_key(Description=f"sim2real appconfig {purpose} key",
                          Tags=[{"TagKey": "sim2real", "TagValue": "kms-key-switch"}])["KeyMetadata"]
    ctx.on_cleanup(_retire_key(kms, meta["KeyId"]))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}",
        meta["Arn"]), f"CreateKey returned an ARN of unexpected form: {meta['Arn']!r}"
    return meta["KeyId"], meta["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Changing or clearing a hosted profile's KMS key applies only to versions stored afterwards:
    each version keeps the key it was stored under and every one still reads back byte-exact.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    first_key, first_arn = _new_key(ctx, kms, "first")
    second_key, second_arn = _new_key(ctx, kms, "second")
    alias = "alias/" + ctx.unique_name("sim2real-kswitch-")
    kms.create_alias(AliasName=alias, TargetKeyId=first_key)
    ctx.on_cleanup(_guarded(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    partition = first_arn.split(":")[1]
    alias_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:{alias}"

    app = ac.create_application(Name=ctx.unique_name("sim2real-kswitch-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app), f"CreateApplication returned id {app!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_application(ApplicationId=app),
                            "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(ApplicationId=app, Name="sealed", LocationUri="hosted",
                                              KmsKeyIdentifier=alias, Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, profile), f"CreateConfigurationProfile returned id {profile!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=profile, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    def store(content):
        made = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, Content=content,
            ContentType="application/json")
        number = made["VersionNumber"]
        ctx.on_cleanup(_guarded(lambda n=number: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        return number, made.get("KmsKeyArn")

    def profile_key():
        got = ac.get_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile)
        return got.get("KmsKeyIdentifier"), got.get("KmsKeyArn")

    contents = {1: b'{"seal": "alias"}', 2: b'{"seal": "key-id"}', 3: b'{"seal": "none"}'}
    assert profile_key() == (alias, alias_arn), f"the alias-keyed profile reads {profile_key()!r}"
    stored = {1: store(contents[1])}

    ac.update_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                    KmsKeyIdentifier=second_key)
    assert profile_key() == (second_key, second_arn), (
        f"after switching to the second key the profile reads {profile_key()!r}")
    stored[2] = store(contents[2])

    ac.update_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                    KmsKeyIdentifier="")
    assert profile_key() == (None, None), f"after clearing the key the profile reads {profile_key()!r}"
    stored[3] = store(contents[3])

    expected_keys = {1: alias_arn, 2: second_arn, 3: None}
    assert stored == {n: (n, expected_keys[n]) for n in (1, 2, 3)}, (
        f"versions were stored as (number, key ARN) {stored!r}, expected keys {expected_keys!r}")
    for number, content in contents.items():
        read = ac.get_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number)
        body = read["Content"].read()
        assert (body, read.get("KmsKeyArn")) == (content, expected_keys[number]), (
            f"version {number} reads back as {(body, read.get('KmsKeyArn'))!r}, "
            f"expected {(content, expected_keys[number])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
