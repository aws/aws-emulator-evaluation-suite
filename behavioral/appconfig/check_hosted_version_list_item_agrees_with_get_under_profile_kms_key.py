"""hosted-version-list-item-agrees-with-get-under-profile-kms-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-list-item-agrees-with-get-under-profile-kms-key"
GROUP = "hosted-configuration-version"
SERVICES = ["appconfig"]

_TAG = "hosted-version-kms-summary"
_SHORT_ID = r"[a-z0-9]{4,7}"
_KEY_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SUMMARY_FIELDS = (
    "ApplicationId", "ConfigurationProfileId", "ContentType", "Description",
    "KmsKeyArn", "VersionLabel", "VersionNumber",
)


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already done."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retire_key(kms, key_id):
    """Schedule the key for deletion; an already-pending key is accepted only once read as such."""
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


def _drop_profile(ac, app_id, profile_id, *, budget_s=60.0):
    """Delete the profile, then read until it is gone so its key is retired only afterwards."""
    try:
        ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted profile still reads after {budget_s:.0f}s")
        time.sleep(1.0)


def _read_body(blob) -> bytes:
    return blob.read() if hasattr(blob, "read") else blob


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A hosted version stored under its profile's customer key is summarised by the list exactly as
    Get reports it, KmsKeyArn naming that key, and Get still returns the plaintext that was stored.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("appconfig")

    key = kms.create_key(
        Description="sim2real appconfig hosted version encryption",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda kid=key_id: _retire_key(kms, kid))
    assert re.fullmatch(_KEY_UUID, key_id), (
        f"CreateKey returned a KeyId of unexpected form ({len(key_id)} chars)"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{_KEY_UUID}",
        key_arn,
    ), f"CreateKey returned an ARN of unexpected form ({len(key_arn)} chars)"
    assert key_arn.endswith("/" + key_id), "CreateKey returned an ARN that does not end in its KeyId"

    app_id = ac.create_application(
        Name=ctx.unique_name("sim2real-hvk-app-"), Tags={"sim2real": _TAG}
    )["Id"]
    ctx.on_cleanup(_guarded(lambda a=app_id: ac.delete_application(ApplicationId=a),
                            "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, app_id), f"application id {app_id!r} is not 4-7 lowercase chars"

    profile = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-hvk-cp-"), LocationUri="hosted",
        KmsKeyIdentifier=key_id, Tags={"sim2real": _TAG},
    )
    profile_id = profile["Id"]
    ctx.on_cleanup(lambda a=app_id, p=profile_id: _drop_profile(ac, a, p))
    assert re.fullmatch(_SHORT_ID, profile_id), f"profile id {profile_id!r} is not 4-7 lowercase chars"

    read_profile = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert read_profile.get("KmsKeyArn") == key_arn, (
        "GetConfigurationProfile KmsKeyArn does not name the key the profile was created with: "
        f"present={'KmsKeyArn' in read_profile}"
    )
    assert read_profile.get("KmsKeyIdentifier") == key_id, (
        "GetConfigurationProfile KmsKeyIdentifier is not the identifier the create sent: "
        f"present={'KmsKeyIdentifier' in read_profile}"
    )

    payload = b'{"palette": "amber", "retries": 3}'
    created = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=payload,
        ContentType="application/json", Description="amber palette settings",
        VersionLabel="amber-release",
    )
    number = created["VersionNumber"]
    ctx.on_cleanup(_guarded(
        lambda a=app_id, p=profile_id, n=number: ac.delete_hosted_configuration_version(
            ApplicationId=a, ConfigurationProfileId=p, VersionNumber=n),
        "ResourceNotFoundException"))
    assert number == 1, f"the first version of a new profile was numbered {number!r}, not 1"

    got = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number)
    body = _read_body(got["Content"])
    assert body == payload, f"Get returned {body!r}, the create stored {payload!r}"
    assert got.get("KmsKeyArn") == key_arn, (
        "GetHostedConfigurationVersion KmsKeyArn does not name the profile's key: "
        f"present={'KmsKeyArn' in got}"
    )

    listed = [
        item
        for page in ac.get_paginator("list_hosted_configuration_versions").paginate(
            ApplicationId=app_id, ConfigurationProfileId=profile_id)
        for item in page["Items"]
    ]
    assert [i["VersionNumber"] for i in listed] == [number], (
        f"the list holds versions {[i['VersionNumber'] for i in listed]!r}, expected only {number}"
    )
    item = listed[0]
    differing = [f for f in _SUMMARY_FIELDS if item.get(f) != got.get(f)]
    assert differing == [], (
        f"the list item and Get disagree on {differing!r}; "
        f"list has {sorted(k for k in item if k in _SUMMARY_FIELDS)!r}, "
        f"Get has {sorted(k for k in got if k in _SUMMARY_FIELDS)!r}"
    )
    expected = {
        "ApplicationId": app_id, "ConfigurationProfileId": profile_id,
        "ContentType": "application/json", "Description": "amber palette settings",
        "KmsKeyArn": key_arn, "VersionLabel": "amber-release", "VersionNumber": number,
    }
    wrong = [f for f, v in expected.items() if item.get(f) != v]
    assert wrong == [], f"the list item departs from what was created on {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
