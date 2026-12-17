"""deployment-of-a-version-id-the-secret-never-had-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deployment-of-a-version-id-the-secret-never-had-rejected'
GROUP = 'configuration-data-plane'
SERVICES = ['appconfig', 'secretsmanager']

_TAG = {"sim2real": "appconfig-secret-version"}
_ENDED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _undo(delete, *absent_codes: str):
    """A teardown that raises on any failure other than the resource's own not-found codes."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _code_and_message(call) -> tuple:
    """The refusal ``call`` raises as ``(code, message)``; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {accepted!r}")


def _retrieval_role(iam, name: str, secret_arn: str) -> str:
    """Role for AppConfig to assume, allowed GetSecretValue on one secret only."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn,
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="get-value", PolicyDocument=json.dumps(allow))
    return arn


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _new_profile(ac, role_arn: str, **request) -> str:
    """CreateConfigurationProfile, retried only while the fresh role cannot be assumed yet."""
    wait = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            early = err["Message"] == f"Error trying to assume role {role_arn}"
            if err["Code"] != "BadRequestException" or not early or attempt == 9:
                raise
            # A new role's trust policy reaches the service principal after a delay.
            time.sleep(wait)
            wait = min(wait * 2, 20.0)
    raise AssertionError("unreachable")


def _final_state(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state in _ENDED:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {state!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploying a Secrets Manager-backed profile at a well-formed VersionId the secret never had is
    refused and records no deployment, after the secret's real VersionId deployed.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_StartDeployment.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    name = ctx.unique_name("sim2real-xsvc-acver-")
    created = sm.create_secret(
        Name=name,
        SecretString=json.dumps({"retries": 3}),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )
    secret_arn = created["ARN"]
    ctx.on_cleanup(_undo(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    real_version = created["VersionId"]
    assert _UUID.fullmatch(real_version), "CreateSecret returned a VersionId that is not a 36-character UUID"
    unknown_version = str(uuid.uuid5(uuid.NAMESPACE_URL, f"never-a-version/{name}"))
    assert _UUID.fullmatch(unknown_version), "the refused VersionId must have a real VersionId's shape"
    listed, token = set(), None
    while True:
        more = {"NextToken": token} if token else {}
        page = sm.list_secret_version_ids(SecretId=secret_arn, **more)
        listed |= {v["VersionId"] for v in page["Versions"]}
        token = page.get("NextToken")
        if not token:
            break
    assert unknown_version not in listed and real_version in listed, (
        f"the secret lists {len(listed)} version(s); the real one must be among them, the other not"
    )

    role = ctx.unique_name("sim2real-xsvc-acverr-")
    role_arn = _retrieval_role(iam, role, secret_arn)
    ctx.on_cleanup(_undo(lambda: _delete_role(iam, role), "NoSuchEntity"))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acvera-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_undo(lambda: ac.delete_application(ApplicationId=app_id),
                         "ResourceNotFoundException"))
    env_id = ac.create_environment(ApplicationId=app_id, Name="stage", Tags=_TAG)["Id"]
    ctx.on_cleanup(_undo(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    profile_id = _new_profile(
        ac, role_arn,
        ApplicationId=app_id, Name="secret-sourced",
        LocationUri=f"secretsmanager://{name}", Type="AWS.Freeform", Tags=_TAG,
    )
    ctx.on_cleanup(_undo(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acvers-"),
        DeploymentDurationInMinutes=0, GrowthFactor=100, FinalBakeTimeInMinutes=0,
        ReplicateTo="NONE", Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_undo(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                         "ResourceNotFoundException"))
    common = dict(ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
                  ConfigurationProfileId=profile_id)

    number = ac.start_deployment(ConfigurationVersion=real_version, **common)["DeploymentNumber"]
    state = _final_state(ac, app_id, env_id, number)
    assert state == "COMPLETE", f"deploying the secret's real VersionId ended {state!r}"

    got = _code_and_message(
        lambda: ac.start_deployment(ConfigurationVersion=unknown_version, **common)
    )
    code, message = got
    assert code == "ResourceNotFoundException", (
        f"deploying a VersionId the secret never had gave code {code!r}"
    )
    assert message.startswith("Secret secretsmanager://") and message.endswith(" not found"), (
        f"the not-found refusal is worded differently: {message!r}"
    )
    assert name in message, "the not-found refusal does not name the deployed secret"
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    recorded = [item["ConfigurationVersion"] for page in pages for item in page["Items"]]
    assert recorded == [real_version], (
        f"{len(recorded)} deployment(s) recorded; only the real VersionId's deployment should be"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
