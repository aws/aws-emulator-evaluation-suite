"""deployment-encrypts-under-a-key-other-than-the-profile-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-encrypts-under-a-key-other-than-the-profile-key"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_LABEL = {"sim2real": "deployment-second-key"}
_HOSTED_CTX = "kms:EncryptionContext:aws:appconfig:hostedconfigurationversion:arn"
_DEPLOY_CTX = "kms:EncryptionContext:aws:appconfig:deployment:arn"
_RESOURCE_ID = re.compile(r"[a-z0-9]{4,7}")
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


def _schedule_retirement(kms, key_ids: list) -> None:
    """Schedule each created key for deletion; a key already pending is accepted after a read."""
    errors = []
    for key_id in key_ids:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                continue
            if (code == "KMSInvalidStateException"
                    and kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion"):
                continue
            errors.append(exc)
    if errors:
        raise errors[0]


def _scoped_key(kms, root: str, context_key: str, value: str, label: str, made: list,
                arn_form: str) -> str:
    """A key the account manages freely but may use for data keys only under one context value."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
             "NotAction": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
             "Resource": "*"},
            {"Sid": "ScopedUse", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {context_key: value}}},
        ],
    }
    meta = kms.create_key(Description=f"sim2real {label}", Policy=json.dumps(policy),
                          Tags=[{"TagKey": "sim2real", "TagValue": label}])["KeyMetadata"]
    made.append(meta["Arn"])
    assert re.fullmatch(arn_form, meta["Arn"]), f"the {label} ARN {meta['Arn']!r} is not a key ARN here"
    return meta["Arn"]


def _settled(ac, app: str, env: str, number: int, ctx) -> dict:
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        dep = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment's KmsKeyIdentifier need not be the profile's key: the deployed data is encrypted
    under the deployment's key, and the profile's key, scoped to the hosted version, is refused.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-deploying.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    key_arn_form = rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"

    made_keys: list = []
    ctx.on_cleanup(lambda: _schedule_retirement(kms, made_keys))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-twokey-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.fullmatch(app), f"application id {app!r} does not match ^[a-z0-9]{{4,7}}$"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-twokey-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR", ReplicateTo="NONE",
        Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.fullmatch(strategy), f"strategy id {strategy!r} does not match ^[a-z0-9]{{4,7}}$"
    env = ac.create_environment(ApplicationId=app, Name="primary", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _RESOURCE_ID.fullmatch(env), f"environment id {env!r} does not match ^[a-z0-9]{{4,7}}$"
    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="source", LocationUri="hosted", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _RESOURCE_ID.fullmatch(prof), f"profile id {prof!r} does not match ^[a-z0-9]{{4,7}}$"

    base = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
    version_arn = f"{base}/configurationprofile/{prof}/hostedconfigurationversion/1"
    deployment_arn = f"{base}/environment/{env}/deployment/1"
    profile_key = _scoped_key(kms, root, _HOSTED_CTX, version_arn, "profile-key", made_keys,
                              key_arn_form)
    deploy_key = _scoped_key(kms, root, _DEPLOY_CTX, deployment_arn, "deployment-key", made_keys,
                             key_arn_form)
    assert profile_key != deploy_key, "two create_key calls returned the same key"

    ac.update_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=prof, KmsKeyIdentifier=profile_key)
    ver = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof,
        Content=b"retries=3\n", ContentType="text/plain")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1),
        "ResourceNotFoundException"))
    assert ver.get("KmsKeyArn") == profile_key, (
        f"the hosted version reported key {ver.get('KmsKeyArn')!r}, not the profile's key")

    def deploy_under(key_arn: str) -> dict:
        return ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=prof, ConfigurationVersion="1", KmsKeyIdentifier=key_arn,
            Tags=_LABEL)

    try:
        stray = deploy_under(profile_key)
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(
            f"the profile's key, scoped to the hosted version, encrypted deployment "
            f"{stray.get('DeploymentNumber')!r}")
    lead = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: "
            f"{profile_key} because no resource-based policy allows the kms:GenerateDataKey action "
            "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ")
    trail = "; Proxy: null)"
    assert code == "BadRequestException", f"the profile-key deployment was refused with {code!r}: {msg!r}"
    assert msg.startswith(lead) and msg.endswith(trail), f"profile-key refusal message was {msg!r}"
    assert re.fullmatch(_UUID, msg[len(lead):-len(trail)]), f"profile-key refusal message was {msg!r}"
    none_yet = ac.list_deployments(ApplicationId=app, EnvironmentId=env)["Items"]
    assert none_yet == [], f"the refused deployment left {len(none_yet)} deployment(s) listed"

    started = deploy_under(deploy_key)
    assert started["DeploymentNumber"] == 1, (
        f"the first deployment was numbered {started['DeploymentNumber']!r}")

    done = _settled(ac, app, env, 1, ctx)
    assert done["State"] == "COMPLETE", f"the deployment ended {done['State']!r}"
    assert done.get("KmsKeyArn") == deploy_key, (
        f"the deployment reports key {done.get('KmsKeyArn')!r}, not the key it was given")
    assert done.get("KmsKeyIdentifier") == deploy_key, (
        f"the deployment echoes identifier {done.get('KmsKeyIdentifier')!r}, not the one sent")
    assert done["ConfigurationVersion"] == "1", (
        f"the deployment carried version {done['ConfigurationVersion']!r}")

    env_now = ac.get_environment(ApplicationId=app, EnvironmentId=env)
    assert env_now["State"] == "ReadyForDeployment", (
        f"the environment is {env_now['State']!r} after the deployment completed")

    source = ac.get_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1)
    assert source.get("KmsKeyArn") == profile_key, (
        f"the deployed version now reports key {source.get('KmsKeyArn')!r}, not its own key")
    assert source["Content"].read() == b"retries=3\n", "the deployed version no longer decrypts"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
