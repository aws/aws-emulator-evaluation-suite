"""deployment-under-a-key-that-denies-generate-data-key-rejected."""
from __future__ import annotations

import json

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-under-a-key-that-denies-generate-data-key-rejected"
GROUP = "deployment"
SERVICES = ["appconfig", "kms"]

_ID = re.compile(r"[a-z0-9]{4,7}")
_TAGS = {"sim2real": "appconfig-denying-key"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an invalid state counts as done only once it reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _deployment_numbers(ac, app_id: str, env_id: str) -> list[int]:
    numbers = []
    for page in ac.get_paginator("list_deployments").paginate(ApplicationId=app_id,
                                                              EnvironmentId=env_id):
        numbers.extend(item["DeploymentNumber"] for item in page["Items"])
    return sorted(numbers)


def _wait_terminal(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    """Read the deployment until it reaches a terminal state; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _key_policy(account: str, partition: str, deny_data_keys: bool) -> str:
    """The account administers the key; optionally every principal in it is denied GenerateDataKey."""
    root = f"arn:{partition}:iam::{account}:root"
    statements = [{"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if deny_data_keys:
        statements.append({"Sid": "NoDataKeys", "Effect": "Deny", "Principal": {"AWS": root},
                           "Action": "kms:GenerateDataKey", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment under a customer managed key whose policy denies kms:GenerateDataKey is refused
    with BadRequestException and starts nothing; once the denial is lifted the same request deploys.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-deploying.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    key = kms.create_key(Description="sim2real appconfig deployment key",
                         Policy=_key_policy(ctx.account, partition, deny_data_keys=True),
                         Tags=[{"TagKey": "sim2real", "TagValue": "appconfig-denying-key"}])
    key_id = key["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    key_arn = key["KeyMetadata"]["Arn"]
    assert re.fullmatch(rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
                        key_arn), "CreateKey returned an ARN not shaped as this key's ARN"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-dk-app-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id), f"CreateApplication returned an Id shaped {app_id!r}"

    env_id = ac.create_environment(ApplicationId=app_id, Name="guarded", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(env_id), f"CreateEnvironment returned an Id shaped {env_id!r}"

    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name="guarded-doc", LocationUri="hosted", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=profile_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _ID.fullmatch(profile_id), f"CreateConfigurationProfile returned an Id shaped {profile_id!r}"

    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-dk-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100.0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(strategy_id), f"CreateDeploymentStrategy returned an Id shaped {strategy_id!r}"

    number = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id, Content=b'{"tier": "gold"}',
        ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=number),
        "ResourceNotFoundException"))

    request = dict(ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
                   ConfigurationProfileId=profile_id, ConfigurationVersion=str(number),
                   KmsKeyIdentifier=key_arn)
    got = _refusal(lambda: ac.start_deployment(**request))
    # The wrapped key-service error carries its own request id, which no API returns to the caller.
    head = (f"User: {caller} is not authorized to perform: kms:GenerateDataKey on resource: {key_arn} "
            "with an explicit deny in a resource-based policy (Service: AWSKMS; Status Code: 400; "
            "Error Code: AccessDeniedException; Request ID: ")
    tail = "; Proxy: null)"
    code, message = got
    shown = message.replace(caller, "<caller>").replace(ctx.account, "<account>")
    assert code == "BadRequestException" and message.startswith(head) and message.endswith(tail), (
        f"a deployment under a key denying GenerateDataKey was refused with {code!r}: {shown!r}")
    assert _deployment_numbers(ac, app_id, env_id) == [], "the refused request must start no deployment"

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, partition, deny_data_keys=False))
    started = None
    for attempt in range(8):
        # A key policy change reaches the key service's authorizer shortly after it is written.
        try:
            started = ac.start_deployment(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BadRequestException":
                raise
            time.sleep(min(2 ** attempt, 15))
    assert started is not None, "the request still failed after the key policy stopped denying it"
    left = ctx.time_left()
    left = 300.0 if left is None else left
    done = _wait_terminal(ac, app_id, env_id, started["DeploymentNumber"], max(30.0, left - 120.0))
    assert done["State"] == "COMPLETE", f"the deployment after lifting the denial ended {done['State']!r}"
    assert _deployment_numbers(ac, app_id, env_id) == [started["DeploymentNumber"]], (
        "only the deployment started after the denial was lifted should be listed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
