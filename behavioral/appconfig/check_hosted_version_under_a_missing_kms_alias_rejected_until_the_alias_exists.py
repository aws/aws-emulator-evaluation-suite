"""hosted-version-under-a-missing-kms-alias-rejected-until-the-alias-exists."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-under-a-missing-kms-alias-rejected-until-the-alias-exists"
GROUP = "encryption"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "kms-alias-pending"}
_ID = r"[a-z0-9]{4,7}"
_BODY = b'{"palette": "teal", "rows": 12}'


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


def _refused(fn):
    """(code, message, status) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _version_numbers(ac, app_id, profile_id):
    pages = ac.get_paginator("list_hosted_configuration_versions").paginate(
        ApplicationId=app_id, ConfigurationProfileId=profile_id)
    return sorted(item["VersionNumber"] for page in pages for item in page["Items"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A hosted profile may name a KMS alias that does not exist yet, but storing a version under it
    is refused with BadRequestException and stores nothing; once the alias exists the same call works.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")

    key = kms.create_key(Description="sim2real appconfig hosted data key",
                         Tags=[{"TagKey": "sim2real", "TagValue": "kms-alias-pending"}])["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(_retire_key(kms, key_id))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
                        key["Arn"]), f"CreateKey returned an ARN of unexpected form: {key['Arn']!r}"
    partition = key["Arn"].split(":")[1]

    app = ac.create_application(Name=ctx.unique_name("sim2real-kmsal-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app), f"CreateApplication returned id {app!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_application(ApplicationId=app),
                            "ResourceNotFoundException"))

    # Control: a profile keyed to an alias that exists stores the version.
    live_alias = "alias/" + ctx.unique_name("sim2real-kmsal-live-")
    kms.create_alias(AliasName=live_alias, TargetKeyId=key_id)
    ctx.on_cleanup(_guarded(lambda: kms.delete_alias(AliasName=live_alias), "NotFoundException"))
    live = ac.create_configuration_profile(ApplicationId=app, Name="keyed-live", LocationUri="hosted",
                                           KmsKeyIdentifier=live_alias, Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, live), f"CreateConfigurationProfile returned id {live!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=live, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    stored = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=live, Content=_BODY, ContentType="application/json")
    ctx.on_cleanup(_guarded(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=live, VersionNumber=1), "ResourceNotFoundException"))
    assert stored["VersionNumber"] == 1, (
        f"the control's first version was numbered {stored['VersionNumber']!r}, not 1")

    # The broken input: an alias name no key carries yet.
    pending_alias = "alias/" + ctx.unique_name("sim2real-kmsal-pend-")
    pending_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:{pending_alias}"
    created = ac.create_configuration_profile(ApplicationId=app, Name="keyed-pending",
                                              LocationUri="hosted", KmsKeyIdentifier=pending_alias,
                                              Tags=_TAGS)
    pending = created["Id"]
    assert re.fullmatch(_ID, pending), f"CreateConfigurationProfile returned id {pending!r}, not {_ID}"
    ctx.on_cleanup(_guarded(lambda: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=pending, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert (created.get("KmsKeyIdentifier"), created.get("KmsKeyArn")) == (pending_alias, pending_arn), (
        "the profile naming a missing alias recorded identifier/ARN "
        f"{(created.get('KmsKeyIdentifier'), created.get('KmsKeyArn'))!r}")

    code, message, status = _refused(lambda: ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=pending, Content=_BODY,
        ContentType="application/json"))
    head = (f"Alias {pending_arn} is not found. (Service: AWSKMS; Status Code: 400; "
            "Error Code: NotFoundException; Request ID: ")
    tail = "; Proxy: null)"
    assert (code, status) == ("BadRequestException", 400), (
        f"storing a version under a missing alias gave {code!r} HTTP {status!r}")
    assert message.startswith(head) and message.endswith(tail), (
        f"refusal message {message!r} is not the KMS alias-not-found message for the pending alias")
    left = _version_numbers(ac, app, pending)
    assert left == [], f"the refused create still stored versions {left!r}"

    # Restore: point the pending alias at the key; the identical call now stores version 1.
    kms.create_alias(AliasName=pending_alias, TargetKeyId=key_id)
    ctx.on_cleanup(_guarded(lambda: kms.delete_alias(AliasName=pending_alias), "NotFoundException"))
    retried = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=pending, Content=_BODY, ContentType="application/json")
    ctx.on_cleanup(_guarded(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=pending, VersionNumber=1), "ResourceNotFoundException"))
    assert retried["VersionNumber"] == 1, (
        f"after the alias appeared the first stored version was {retried['VersionNumber']!r}, not 1")
    read = ac.get_hosted_configuration_version(ApplicationId=app, ConfigurationProfileId=pending,
                                               VersionNumber=1)
    body = read["Content"].read()
    assert body == _BODY, f"the version stored once the alias existed reads back as {body!r}"
    after = _version_numbers(ac, app, pending)
    assert after == [1], f"the pending profile lists versions {after!r}, expected [1]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
