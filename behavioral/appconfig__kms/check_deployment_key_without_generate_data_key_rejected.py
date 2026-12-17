"""deployment-key-without-generate-data-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-key-without-generate-data-key-rejected"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_LABEL = {"sim2real": "deployment-no-data-key"}
_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_removal(kms, created: list) -> None:
    """Put every created key into its 7-day deletion window; a pending key is confirmed by a read."""
    failed = []
    for key_id in created:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                continue
            if (code == "KMSInvalidStateException"
                    and kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion"):
                continue
            failed.append(exc)
    if failed:
        raise failed[0]


def _key_policy(root: str, use_actions: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": root},
             "NotAction": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
             "Resource": "*"},
            {"Sid": "Use", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": use_actions, "Resource": "*"},
        ],
    })


def _rejected(fn) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted one fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"StartDeployment was accepted as number {answer.get('DeploymentNumber')!r}")


def _finish(ac, app: str, env: str, number: int, ctx) -> dict:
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


def _deployments(ac, app: str, env: str) -> list:
    numbers = []
    for page in ac.get_paginator("list_deployments").paginate(ApplicationId=app, EnvironmentId=env):
        numbers.extend(item["DeploymentNumber"] for item in page["Items"])
    return sorted(numbers)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment with a KmsKeyIdentifier generates a KMS data key under that key at once, so a
    key whose policy allows Decrypt but not GenerateDataKey refuses the deployment outright.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    created_keys: list = []
    ctx.on_cleanup(lambda: _schedule_key_removal(kms, created_keys))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-nodk-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(app), f"application id {app!r} is not 4-7 lowercase letters or digits"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-nodk-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR", ReplicateTo="NONE",
        Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(strategy), f"strategy id {strategy!r} is not 4-7 lowercase letters or digits"
    plain_env = ac.create_environment(ApplicationId=app, Name="unkeyed", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app, EnvironmentId=plain_env, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(plain_env), f"unkeyed environment id {plain_env!r} is not 4-7 lowercase letters or digits"
    keyed_env = ac.create_environment(ApplicationId=app, Name="keyed", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app, EnvironmentId=keyed_env, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(keyed_env), f"keyed environment id {keyed_env!r} is not 4-7 lowercase letters or digits"
    assert keyed_env != plain_env, "both environments were given the same id"
    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="limits", LocationUri="hosted", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _APPCONFIG_ID.fullmatch(prof), f"profile id {prof!r} is not 4-7 lowercase letters or digits"
    ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof,
        Content=b'{"burst": 40}', ContentType="application/json")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1),
        "ResourceNotFoundException"))

    key = kms.create_key(Description="sim2real decrypt-only key",
                         Policy=_key_policy(root, ["kms:Decrypt"]),
                         Tags=[{"TagKey": "sim2real", "TagValue": "decrypt-only"}])["KeyMetadata"]["Arn"]
    created_keys.append(key)
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID.pattern}",
        key), f"the created key ARN {key!r} is not a key ARN in this account and Region"

    control = ac.start_deployment(
        ApplicationId=app, EnvironmentId=plain_env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion="1")
    assert control["DeploymentNumber"] == 1, (
        f"the unkeyed deployment was numbered {control['DeploymentNumber']!r}")
    assert _finish(ac, app, plain_env, 1, ctx)["State"] == "COMPLETE", (
        "the same version deployed without a key did not complete")

    def keyed():
        return ac.start_deployment(
            ApplicationId=app, EnvironmentId=keyed_env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=prof, ConfigurationVersion="1", KmsKeyIdentifier=key)

    code, msg = _rejected(keyed)
    assert code == "BadRequestException", f"the keyed deployment was refused with {code!r}: {msg!r}"
    prefix = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {key} "
              "because no resource-based policy allows the kms:GenerateDataKey action "
              "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ")
    suffix = "; Proxy: null)"
    assert msg.startswith(prefix) and msg.endswith(suffix), f"refusal message was {msg!r}"
    assert _UUID.fullmatch(msg[len(prefix):-len(suffix)]), f"refusal message was {msg!r}"

    refused_list = _deployments(ac, app, keyed_env)
    assert refused_list == [], f"the refused environment lists deployments {refused_list!r}"
    keyed_state = ac.get_environment(ApplicationId=app, EnvironmentId=keyed_env)["State"]
    assert keyed_state == "ReadyForDeployment", (
        f"the refused environment is {keyed_state!r}, not ready for a deployment")

    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_key_policy(root, ["kms:Decrypt", "kms:GenerateDataKey"]))
    accepted = None
    for attempt in range(8):
        try:
            accepted = keyed()
            break
        except ClientError as exc:
            # A key policy change reaches KMS authorization shortly after PutKeyPolicy returns.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert accepted is not None and accepted["DeploymentNumber"] == 1, (
        f"with GenerateDataKey allowed the deployment answered {accepted!r}; the refusal must not "
        "have used a deployment number")
    finished = _finish(ac, app, keyed_env, 1, ctx)
    assert finished["State"] == "COMPLETE", f"the keyed deployment ended {finished['State']!r}"
    assert finished.get("KmsKeyArn") == key, "the keyed deployment reports a different key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
