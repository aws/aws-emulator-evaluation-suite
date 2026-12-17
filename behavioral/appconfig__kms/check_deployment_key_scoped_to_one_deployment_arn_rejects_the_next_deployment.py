"""deployment-key-scoped-to-one-deployment-arn-rejects-the-next-deployment."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-key-scoped-to-one-deployment-arn-rejects-the-next-deployment"
GROUP = "encryption"
SERVICES = ["appconfig", "kms"]

_LABEL = {"sim2real": "deployment-arn-context"}
_CONTEXT = "kms:EncryptionContext:aws:appconfig:deployment:arn"
_SHORT_ID = re.compile(r"[a-z0-9]{4,7}")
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


def _retire(kms, key_ids: list) -> None:
    """Schedule each key for deletion once nothing uses it; pending deletion is confirmed by a read."""
    problems = []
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
            problems.append(exc)
    if problems:
        raise problems[0]


def _policy(root: str, allowed_arns: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Keyholder", "Effect": "Allow", "Principal": {"AWS": root},
             "NotAction": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*"],
             "Resource": "*"},
            {"Sid": "NamedDeployments", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {_CONTEXT: allowed_arns}}},
        ],
    })


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the deployment was accepted: number {result.get('DeploymentNumber')!r}")


def _completed(ac, app: str, env: str, number: int, ctx) -> dict:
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


def _numbers(ac, app: str, env: str) -> list:
    found = []
    for page in ac.get_paginator("list_deployments").paginate(ApplicationId=app, EnvironmentId=env):
        found.extend(item["DeploymentNumber"] for item in page["Items"])
    return sorted(found)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AppConfig asks KMS for a deployment's data key under aws:appconfig:deployment:arn set to that
    deployment's own ARN, so a key scoped to deployment 1 refuses deployment 2 until it names it.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    keys: list = []
    ctx.on_cleanup(lambda: _retire(kms, keys))

    app = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-deparn-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    assert _SHORT_ID.fullmatch(app), f"application id {app!r} is not 4-7 lowercase letters or digits"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-deparn-now-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, GrowthType="LINEAR", ReplicateTo="NONE",
        Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _SHORT_ID.fullmatch(strategy), f"strategy id {strategy!r} is not 4-7 lowercase letters or digits"
    env = ac.create_environment(ApplicationId=app, Name="stage", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app, EnvironmentId=env, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _SHORT_ID.fullmatch(env), f"environment id {env!r} is not 4-7 lowercase letters or digits"
    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="flags", LocationUri="hosted", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app, ConfigurationProfileId=prof, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _SHORT_ID.fullmatch(prof), f"profile id {prof!r} is not 4-7 lowercase letters or digits"
    ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof,
        Content=b"mode=steady\n", ContentType="text/plain")
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=1),
        "ResourceNotFoundException"))

    env_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}/environment/{env}"
    first_arn = f"{env_arn}/deployment/1"
    second_arn = f"{env_arn}/deployment/2"
    key = kms.create_key(Description="sim2real deployment-scoped key",
                         Policy=_policy(root, [first_arn]),
                         Tags=[{"TagKey": "sim2real", "TagValue": "deployment-arn"}])["KeyMetadata"]["Arn"]
    keys.append(key)
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID.pattern}",
        key), f"the created key ARN {key!r} is not a key ARN in this account and Region"

    def deploy():
        return ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=prof, ConfigurationVersion="1", KmsKeyIdentifier=key)

    first = deploy()
    assert first["DeploymentNumber"] == 1, f"first deployment numbered {first['DeploymentNumber']!r}"
    assert _completed(ac, app, env, 1, ctx)["State"] == "COMPLETE", (
        "deployment 1, whose ARN the key names, did not complete")

    code, msg = _refusal(deploy)
    assert code == "BadRequestException", f"deployment 2 was refused with {code!r}: {msg!r}"
    head = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {key} "
            "because no resource-based policy allows the kms:GenerateDataKey action "
            "(Service: AWSKMS; Status Code: 400; Error Code: AccessDeniedException; Request ID: ")
    tail = "; Proxy: null)"
    assert msg.startswith(head) and msg.endswith(tail), f"refusal message was {msg!r}"
    assert _UUID.fullmatch(msg[len(head):-len(tail)]), f"refusal message was {msg!r}"

    after_refusal = _numbers(ac, app, env)
    assert after_refusal == [1], (
        f"after the refusal the environment lists deployments {after_refusal!r}")

    kms.put_key_policy(KeyId=key, PolicyName="default", Policy=_policy(root, [first_arn, second_arn]))
    second = None
    for attempt in range(8):
        try:
            second = deploy()
            break
        except ClientError as exc:
            # A key policy change reaches KMS authorization shortly after PutKeyPolicy returns.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert second is not None and second["DeploymentNumber"] == 2, (
        f"once the key named deployment 2 the call answered {second!r}")
    final = _completed(ac, app, env, 2, ctx)
    assert final["State"] == "COMPLETE", f"deployment 2 ended {final['State']!r}"
    assert final.get("KmsKeyArn") == key, "deployment 2 reports a key other than the scoped one"
    listed = _numbers(ac, app, env)
    assert listed == [1, 2], f"the environment lists deployments {listed!r}, expected [1, 2]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
