"""deployment-reports-a-customer-key-only-when-it-names-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-reports-a-customer-key-only-when-it-names-one"
GROUP = "deployment-encryption"
SERVICES = ["appconfig"]

_TERMINAL = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _guarded(undo, *gone_codes: str):
    """Cleanup that runs ``undo`` and re-raises anything but the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already pending key is accepted only once read as such."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _wait_application_gone(ac, app_id: str) -> None:
    """Poll GetApplication until AppConfig answers not-found, so the key outlives every consumer."""
    deadline = time.monotonic() + 60.0
    while True:
        try:
            ac.get_application(ApplicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("application still readable 60 s after its delete")
        time.sleep(2.0)


def _settle(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    """Read the deployment until it reaches a terminal state; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _TERMINAL:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s:.0f} s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A hosted deployment started without KmsKeyIdentifier completes and reports no key; one naming a
    customer key by alias reports the alias ARN and serves its content, leaving the first keyless.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-deploying.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-acdk-")
    tag_ac = {"sim2real": CHECK}

    key = kms.create_key(
        Description=f"{label} deployment encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", key_arn
    ), f"CreateKey returned an ARN not shaped as this account's key: {key_arn!r}"

    alias = f"alias/{label}"
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_guarded(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))

    app_id = ac.create_application(Name=label, Tags=tag_ac)["Id"]
    ctx.on_cleanup(lambda a=app_id: _wait_application_gone(ac, a))
    ctx.on_cleanup(_guarded(lambda a=app_id: ac.delete_application(ApplicationId=a),
                            "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id {app_id!r} is off its pattern"

    env_id = ac.create_environment(ApplicationId=app_id, Name=f"{label}-env", Tags=tag_ac)["Id"]
    ctx.on_cleanup(_guarded(
        lambda a=app_id, e=env_id: ac.delete_environment(
            ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), (
        f"the new environment has id {env_id!r}, not 4 to 7 lowercase letters or digits"
    )

    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=f"{label}-cfg", LocationUri="hosted",
        Type="AWS.Freeform", Tags=tag_ac,
    )["Id"]
    ctx.on_cleanup(_guarded(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", profile_id), (
        f"the new configuration profile has id {profile_id!r}, not 4 to 7 lowercase letters or digits"
    )

    versions = []
    for body in (b'{"tier":"plain"}', b'{"tier":"sealed"}'):
        number = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id,
            Content=body, ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_guarded(
            lambda a=app_id, p=profile_id, n=number: ac.delete_hosted_configuration_version(
                ApplicationId=a, ConfigurationProfileId=p, VersionNumber=n),
            "ResourceNotFoundException"))
        versions.append(number)
    assert versions == [1, 2], f"hosted versions on a new profile were numbered {versions!r}"

    strategy_id = ac.create_deployment_strategy(
        Name=f"{label}-now", DeploymentDurationInMinutes=0, GrowthFactor=100.0,
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=tag_ac,
    )["Id"]
    ctx.on_cleanup(_guarded(
        lambda s=strategy_id: ac.delete_deployment_strategy(DeploymentStrategyId=s),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", strategy_id), (
        f"the new deployment strategy has id {strategy_id!r}, not 4 to 7 lowercase letters or digits"
    )

    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, (left - 60.0) / 2))
    common = {
        "ApplicationId": app_id, "EnvironmentId": env_id,
        "DeploymentStrategyId": strategy_id, "ConfigurationProfileId": profile_id,
    }

    plain_start = ac.start_deployment(ConfigurationVersion=str(versions[0]), **common)
    plain_no = plain_start["DeploymentNumber"]
    plain = _settle(ac, app_id, env_id, plain_no, budget)
    assert plain["State"] == "COMPLETE", f"the keyless deployment ended {plain['State']!r}"
    assert "KmsKeyArn" not in plain and "KmsKeyIdentifier" not in plain, (
        f"a deployment that named no key reports one: "
        f"{plain.get('KmsKeyArn')!r} / {plain.get('KmsKeyIdentifier')!r}"
    )

    sealed_start = ac.start_deployment(
        ConfigurationVersion=str(versions[1]), KmsKeyIdentifier=alias, **common
    )
    sealed_no = sealed_start["DeploymentNumber"]
    assert sealed_no == plain_no + 1, (
        f"second deployment numbered {sealed_no!r}, first was {plain_no!r}"
    )
    sealed = _settle(ac, app_id, env_id, sealed_no, budget)
    assert sealed["State"] == "COMPLETE", f"the deployment naming a key ended {sealed['State']!r}"
    partition = key_arn.split(":")[1]
    alias_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:{alias}"
    assert sealed.get("KmsKeyArn") == alias_arn, (
        f"deployment KmsKeyArn is {sealed.get('KmsKeyArn')!r}, expected the alias ARN {alias_arn!r}"
    )
    assert sealed.get("KmsKeyIdentifier") == alias, (
        f"deployment KmsKeyIdentifier is {sealed.get('KmsKeyIdentifier')!r}, expected {alias!r}"
    )
    assert sealed["ConfigurationVersion"] == str(versions[1]), (
        f"the keyed deployment carries version {sealed['ConfigurationVersion']!r}"
    )

    data = ctx.client("appconfigdata")
    token = data.start_configuration_session(
        ApplicationIdentifier=app_id, EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id,
    )["InitialConfigurationToken"]
    assert isinstance(token, str) and token, f"session token is {token!r}"
    served = data.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
    assert served == b'{"tier":"sealed"}', (
        f"the environment serves {served!r} after the keyed deployment"
    )

    again = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=plain_no)
    assert "KmsKeyArn" not in again, (
        f"the keyless deployment reads back with KmsKeyArn {again.get('KmsKeyArn')!r} afterwards"
    )
    listed = {
        d["DeploymentNumber"]: d["State"]
        for page in ac.get_paginator("list_deployments").paginate(
            ApplicationId=app_id, EnvironmentId=env_id)
        for d in page["Items"]
    }
    assert listed == {plain_no: "COMPLETE", sealed_no: "COMPLETE"}, (
        f"the environment lists deployments {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
