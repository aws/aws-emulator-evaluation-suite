"""deployment-with-customer-kms-key-completes-naming-that-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-with-customer-kms-key-completes-naming-that-key"
GROUP = "deployment"
SERVICES = ["appconfig"]

_TAG = "deployment-cmk"
_ENDED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_SHORT_ID = r"[a-z0-9]{4,7}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _undo_unless_absent(undo):
    """Run ``undo``; only ResourceNotFoundException is taken to mean already removed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _short_id(value, operation) -> None:
    """Assert ``value`` has the form of an AppConfig resource id."""
    assert re.fullmatch(_SHORT_ID, value), (
        f"{operation} returned an Id of unexpected form ({len(value)} chars)"
    )


def _until(read, done, *, budget_s):
    """Poll ``read`` until ``done`` holds; raise with the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s:.0f}s; last state {last.get('State')!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 5.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A deployment started with a customer KmsKeyIdentifier runs to COMPLETE, and GetDeployment
    reports that identifier and the key's ARN, while a deployment started without one names no key.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("appconfig")
    left = ctx.time_left()
    wait_s = 240.0 if left is None else max(30.0, min(240.0, left / 3))

    key = kms.create_key(
        Description="sim2real appconfig deployment encryption",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]

    def retire_key(kid=key_id) -> None:
        try:
            kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if (code == "KMSInvalidStateException"
                    and kms.describe_key(KeyId=kid)["KeyMetadata"]["KeyState"] == "PendingDeletion"):
                return
            raise

    ctx.on_cleanup(retire_key)
    assert re.fullmatch(_UUID, key_id), (
        f"CreateKey returned a KeyId of unexpected form ({len(key_id)} chars)"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{_UUID}", key_arn
    ), f"CreateKey returned a key ARN of unexpected form ({len(key_arn)} chars)"
    assert key_arn.endswith("/" + key_id), "CreateKey returned an ARN that does not end in its KeyId"

    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-dck-ds-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100.0, FinalBakeTimeInMinutes=0, ReplicateTo="NONE",
        Tags={"sim2real": _TAG},
    )["Id"]
    ctx.on_cleanup(_undo_unless_absent(
        lambda s=strategy_id: ac.delete_deployment_strategy(DeploymentStrategyId=s)))
    _short_id(strategy_id, "CreateDeploymentStrategy")

    app_id = ac.create_application(
        Name=ctx.unique_name("sim2real-dck-app-"), Tags={"sim2real": _TAG})["Id"]
    ctx.on_cleanup(_undo_unless_absent(lambda a=app_id: ac.delete_application(ApplicationId=a)))
    _short_id(app_id, "CreateApplication")
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-dck-env-"), Tags={"sim2real": _TAG},
    )["Id"]
    ctx.on_cleanup(_undo_unless_absent(
        lambda a=app_id, e=env_id: ac.delete_environment(ApplicationId=a, EnvironmentId=e)))
    _short_id(env_id, "CreateEnvironment")
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-dck-cp-"), LocationUri="hosted",
        Tags={"sim2real": _TAG},
    )["Id"]
    ctx.on_cleanup(_undo_unless_absent(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p)))
    _short_id(profile_id, "CreateConfigurationProfile")
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=b'{"tier": "gold"}',
        ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_undo_unless_absent(
        lambda v=version: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v)))

    def deploy(**extra):
        number = ac.start_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
            ConfigurationProfileId=profile_id, ConfigurationVersion=str(version),
            Tags={"sim2real": _TAG}, **extra,
        )["DeploymentNumber"]

        def settle(n=number) -> None:
            _until(lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                             DeploymentNumber=n),
                   lambda d: d["State"] in _ENDED, budget_s=wait_s)

        ctx.on_cleanup(settle)
        return _until(
            lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeploymentNumber=number),
            lambda d: d["State"] in _ENDED, budget_s=wait_s)

    plain = deploy()
    assert plain["State"] == "COMPLETE", f"the deployment without a key ended {plain['State']!r}"
    assert "KmsKeyArn" not in plain and "KmsKeyIdentifier" not in plain, (
        "a deployment started without KmsKeyIdentifier reports a key: "
        f"{sorted(k for k in plain if k.startswith('Kms'))!r}"
    )

    keyed = deploy(KmsKeyIdentifier=key_id)
    assert keyed["State"] == "COMPLETE", f"the keyed deployment ended {keyed['State']!r}"
    assert keyed["DeploymentNumber"] == plain["DeploymentNumber"] + 1, (
        f"deployment numbers ran {plain['DeploymentNumber']} then {keyed['DeploymentNumber']}"
    )
    assert keyed.get("KmsKeyIdentifier") == key_id, (
        "GetDeployment does not echo the KmsKeyIdentifier the start sent: "
        f"present={'KmsKeyIdentifier' in keyed}"
    )
    assert keyed.get("KmsKeyArn") == key_arn, (
        f"GetDeployment KmsKeyArn does not name the key: present={'KmsKeyArn' in keyed}"
    )
    assert keyed["ConfigurationVersion"] == str(version), (
        f"the keyed deployment carried version {keyed['ConfigurationVersion']!r}, sent {version}"
    )

    env = ac.get_environment(ApplicationId=app_id, EnvironmentId=env_id)
    assert env["State"] == "ReadyForDeployment", (
        f"after both deployments the environment is {env['State']!r}, not ReadyForDeployment"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
