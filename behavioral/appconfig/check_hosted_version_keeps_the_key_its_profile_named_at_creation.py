"""hosted-version-keeps-the-key-its-profile-named-at-creation."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-version-keeps-the-key-its-profile-named-at-creation"
GROUP = "hosted-store-encryption"
SERVICES = ["appconfig"]


def _undo(fn, *absent: str):
    """Wrap a delete so only the resource's own not-found answers count as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _schedule_key_removal(kms, key_id: str) -> None:
    """Put the key on the 7-day deletion schedule; accept a repeat only when it reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if code == "KMSInvalidStateException" and state == "PendingDeletion":
            return
        raise


def _until_app_absent(ac, app_id: str) -> None:
    """Hold the keys back until the application that used them reads as not found."""
    stop = time.monotonic() + 60.0
    while True:
        try:
            ac.get_application(ApplicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the application did not read as deleted within 60 s")
        time.sleep(2.0)


def _new_key(ctx, kms, purpose: str) -> tuple[str, str]:
    """A symmetric customer key of this check, its retirement registered at once."""
    meta = kms.create_key(
        Description=f"sim2real hosted store {purpose}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _schedule_key_removal(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}",
        meta["Arn"],
    ), f"CreateKey answered an ARN off this account's key form: {meta['Arn']!r}"
    return meta["KeyId"], meta["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Each hosted version is sealed with the key its profile named when the version was written:
    a new profile key changes only later versions, and an earlier one deploys under the new key.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    base = ctx.unique_name("sim2real-achk-")
    marks = {"sim2real": CHECK}

    first_id, first_arn = _new_key(ctx, kms, "first")
    _second_id, second_arn = _new_key(ctx, kms, "second")

    app_id = ac.create_application(Name=base, Tags=marks)["Id"]
    ctx.on_cleanup(lambda a=app_id: _until_app_absent(ac, a))
    ctx.on_cleanup(_undo(lambda a=app_id: ac.delete_application(ApplicationId=a),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), (
        f"the new application has id {app_id!r}, not 4 to 7 lowercase letters or digits"
    )
    env_id = ac.create_environment(ApplicationId=app_id, Name=f"{base}-e", Tags=marks)["Id"]
    ctx.on_cleanup(_undo(
        lambda a=app_id, e=env_id: ac.delete_environment(
            ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), (
        f"the new environment has id {env_id!r}, not 4 to 7 lowercase letters or digits"
    )

    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=f"{base}-p", LocationUri="hosted", Type="AWS.Freeform",
        KmsKeyIdentifier=first_id, Tags=marks,
    )["Id"]
    ctx.on_cleanup(_undo(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", profile_id), (
        f"the new configuration profile has id {profile_id!r}, not 4 to 7 lowercase letters or digits"
    )
    prof = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert prof.get("KmsKeyArn") == first_arn, (
        f"profile KmsKeyArn reads {prof.get('KmsKeyArn')!r}, not the first key's ARN"
    )
    assert prof.get("KmsKeyIdentifier") == first_id, (
        f"profile KmsKeyIdentifier reads {prof.get('KmsKeyIdentifier')!r}, not the key id sent"
    )

    def write(body: bytes) -> int:
        n = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id,
            Content=body, ContentType="text/plain",
        )["VersionNumber"]
        ctx.on_cleanup(_undo(
            lambda v=n: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v),
            "ResourceNotFoundException"))
        return n

    def read(n: int) -> dict:
        return ac.get_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=n)

    early_body, late_body = b"mode=early\n", b"mode=late\n"
    early = write(early_body)
    got = read(early)
    assert got.get("KmsKeyArn") == first_arn, (
        f"version {early} reads KmsKeyArn {got.get('KmsKeyArn')!r}, not the profile's first key"
    )
    assert got["Content"].read() == early_body, "version content did not read back byte for byte"

    ac.update_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, KmsKeyIdentifier=second_arn)
    prof = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert prof.get("KmsKeyArn") == second_arn, (
        f"after the update the profile KmsKeyArn reads {prof.get('KmsKeyArn')!r}"
    )

    late = write(late_body)
    assert late == early + 1, f"the second version is numbered {late!r} after {early!r}"
    got_late = read(late)
    assert got_late.get("KmsKeyArn") == second_arn, (
        f"version {late} reads KmsKeyArn {got_late.get('KmsKeyArn')!r}, not the second key"
    )
    assert got_late["Content"].read() == late_body, "the later version's content changed in storage"
    got_early = read(early)
    assert got_early.get("KmsKeyArn") == first_arn, (
        f"version {early} moved to KmsKeyArn {got_early.get('KmsKeyArn')!r} when the profile changed"
    )
    assert got_early["Content"].read() == early_body, "the earlier version no longer reads back"

    strategy_id = ac.create_deployment_strategy(
        Name=f"{base}-s", DeploymentDurationInMinutes=0, GrowthFactor=100.0,
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=marks,
    )["Id"]
    ctx.on_cleanup(_undo(lambda s=strategy_id: ac.delete_deployment_strategy(DeploymentStrategyId=s),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", strategy_id), (
        f"the new deployment strategy has id {strategy_id!r}, not 4 to 7 lowercase letters or digits"
    )
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(early),
        KmsKeyIdentifier=second_arn,
    )["DeploymentNumber"]
    left = ctx.time_left()
    stop = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"deployment {number} still {dep['State']!r} at its deadline")
        time.sleep(2.0)
    assert dep["State"] == "COMPLETE", f"deploying the first-key version ended {dep['State']!r}"
    assert dep.get("KmsKeyArn") == second_arn, (
        f"the deployment reports KmsKeyArn {dep.get('KmsKeyArn')!r}, not the key it named"
    )

    data = ctx.client("appconfigdata")
    token = data.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id,
    )["InitialConfigurationToken"]
    assert isinstance(token, str) and token, f"StartConfigurationSession gave token {token!r}"
    served = data.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
    assert served == early_body, f"the environment serves {served!r}, not the first-key version"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
