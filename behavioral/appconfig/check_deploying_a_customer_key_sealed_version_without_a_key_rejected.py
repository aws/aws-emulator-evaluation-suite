"""deploying-a-customer-key-sealed-version-without-a-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploying-a-customer-key-sealed-version-without-a-key-rejected"
GROUP = "deployment-encryption"
SERVICES = ["appconfig"]


def _tolerating(delete, *missing: str):
    """Cleanup for ``delete`` that treats only the named not-found codes as already removed."""

    def cleanup() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check, quoting it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a repeat is fine only when the key already reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        pending = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion"
        if not (exc.response["Error"]["Code"] == "KMSInvalidStateException" and pending):
            raise


def _await_app_deleted(ac, app_id: str) -> None:
    """The key stays until the application holding its sealed data reads as not found."""
    limit = time.monotonic() + 60.0
    while True:
        try:
            ac.get_application(ApplicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError("the application was still readable 60 s after DeleteApplication")
        time.sleep(2.0)


def _check_id(kind: str, value) -> None:
    """Fail unless ``value`` matches the AppConfig resource id pattern."""
    assert isinstance(value, str) and re.fullmatch(r"[a-z0-9]{4,7}", value), (
        f"the new {kind} has id {value!r}, not 4 to 7 lowercase letters or digits"
    )


def _await_terminal(ctx, ac, app_id: str, env_id: str, number: int) -> dict:
    """Poll one deployment until it reaches a terminal state, within the check's remaining time."""
    left = ctx.time_left()
    limit = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > limit:
            raise AssertionError(f"deployment {number} was still {dep['State']!r} at its deadline")
        time.sleep(2.0)


def _numbers(ac, app_id: str, env_id: str) -> dict:
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    return {d["DeploymentNumber"]: d["State"] for page in pages for d in page["Items"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """StartDeployment of a hosted version sealed with a customer key is a BadRequestException
    unless it names a KmsKeyIdentifier; nothing deploys, and the call naming the key serves the data.
    An unsealed version of a keyless profile deploys with no KmsKeyIdentifier.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    stem = ctx.unique_name("sim2real-acnk-")
    labels = {"sim2real": CHECK}

    key = kms.create_key(
        Description=f"{stem} sealed hosted data", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _drop_key(kms, k))
    key_arn = key["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}",
        key_arn,
    ), f"CreateKey returned {key_arn!r}, not a key ARN of this account"

    app_id = ac.create_application(Name=stem, Tags=labels)["Id"]
    ctx.on_cleanup(lambda a=app_id: _await_app_deleted(ac, a))
    ctx.on_cleanup(_tolerating(lambda a=app_id: ac.delete_application(ApplicationId=a),
                               "ResourceNotFoundException"))
    _check_id("application", app_id)
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=f"{stem}-env", Tags=labels)["Id"]
    ctx.on_cleanup(_tolerating(
        lambda a=app_id, e=env_id: ac.delete_environment(
            ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    _check_id("environment", env_id)
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=f"{stem}-cfg", LocationUri="hosted", Type="AWS.Freeform",
        KmsKeyIdentifier=key_arn, Tags=labels,
    )["Id"]
    ctx.on_cleanup(_tolerating(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    _check_id("configuration profile", profile_id)
    plain_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=f"{stem}-plain", LocationUri="hosted", Type="AWS.Freeform",
        Tags=labels,
    )["Id"]
    ctx.on_cleanup(_tolerating(
        lambda a=app_id, p=plain_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    _check_id("configuration profile", plain_id)

    payload = b'{"limit":25}'
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=payload, ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_tolerating(
        lambda v=version: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v),
        "ResourceNotFoundException"))
    stored = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version)
    assert stored.get("KmsKeyArn") == key_arn, (
        f"the hosted version reads KmsKeyArn {stored.get('KmsKeyArn')!r}, not the profile's key"
    )

    plain_payload = b'{"limit":40}'
    plain_version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=plain_id,
        Content=plain_payload, ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_tolerating(
        lambda v=plain_version: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=plain_id, VersionNumber=v),
        "ResourceNotFoundException"))
    plain_stored = ac.get_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=plain_id, VersionNumber=plain_version)
    assert "KmsKeyArn" not in plain_stored, (
        f"the version of the keyless profile reads KmsKeyArn {plain_stored.get('KmsKeyArn')!r}"
    )

    strategy_id = ac.create_deployment_strategy(
        Name=f"{stem}-at-once", DeploymentDurationInMinutes=0, GrowthFactor=100.0,
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=labels,
    )["Id"]
    ctx.on_cleanup(_tolerating(
        lambda s=strategy_id: ac.delete_deployment_strategy(DeploymentStrategyId=s),
        "ResourceNotFoundException"))
    _check_id("deployment strategy", strategy_id)

    request = {
        "ApplicationId": app_id, "EnvironmentId": env_id, "DeploymentStrategyId": strategy_id,
        "ConfigurationProfileId": profile_id, "ConfigurationVersion": str(version),
    }
    got = _refusal(lambda: ac.start_deployment(**request))
    assert got == (
        "BadRequestException",
        "KmsKeyIdentifier required when deploying a hosted configuration version that is "
        "encrypted with a customer managed key (CMK)",
    ), f"deploying the sealed version with no key answered {got!r}"
    before = _numbers(ac, app_id, env_id)
    assert before == {}, f"the refused StartDeployment left deployments {before!r}"

    number = ac.start_deployment(KmsKeyIdentifier=key_arn, **request)["DeploymentNumber"]
    dep = _await_terminal(ctx, ac, app_id, env_id, number)
    assert dep["State"] == "COMPLETE", f"the deployment naming the key ended {dep['State']!r}"
    assert number == 1, f"the first accepted deployment is numbered {number!r}"
    after = _numbers(ac, app_id, env_id)
    assert after == {1: "COMPLETE"}, f"the environment lists deployments {after!r}"

    data = ctx.client("appconfigdata")
    token = data.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id,
    )["InitialConfigurationToken"]
    assert isinstance(token, str) and token, f"the session opened with token {token!r}"
    served = data.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
    assert served == payload, f"the environment serves {served!r} instead of the sealed content"

    plain_number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=plain_id, ConfigurationVersion=str(plain_version),
    )["DeploymentNumber"]
    plain_dep = _await_terminal(ctx, ac, app_id, env_id, plain_number)
    assert plain_dep["State"] == "COMPLETE", (
        f"the keyless deployment of the unsealed version ended {plain_dep['State']!r}"
    )
    assert "KmsKeyArn" not in plain_dep, (
        f"the keyless deployment reports KmsKeyArn {plain_dep.get('KmsKeyArn')!r}"
    )
    listed = _numbers(ac, app_id, env_id)
    assert listed == {1: "COMPLETE", 2: "COMPLETE"}, f"the environment lists deployments {listed!r}"
    plain_token = data.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=plain_id,
    )["InitialConfigurationToken"]
    plain_served = data.get_latest_configuration(ConfigurationToken=plain_token)["Configuration"].read()
    assert plain_served == plain_payload, (
        f"the environment serves {plain_served!r} instead of the unsealed content"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
