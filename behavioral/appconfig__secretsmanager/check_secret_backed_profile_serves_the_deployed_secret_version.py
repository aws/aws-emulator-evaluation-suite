"""secret-backed-profile-serves-the-deployed-secret-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'secret-backed-profile-serves-the-deployed-secret-version'
GROUP = 'configuration-data-plane'
SERVICES = ['appconfig', 'secretsmanager']

_TAG = {"sim2real": "appconfig-secret-source"}
_DONE_STATES = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_VERSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_APPCONFIG_ID = re.compile(r"[a-z0-9]{7}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_reader_role(iam, name: str) -> str:
    """A role only AppConfig may assume; returns its ARN."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    return arn


def _grant_read(iam, role: str, secret_arn: str) -> None:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn,
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-one-secret", PolicyDocument=json.dumps(policy))


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _create_profile(ac, role_arn: str, **request) -> str:
    """CreateConfigurationProfile, which assumes the role at once: waits out a new role's propagation."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            not_yet = err["Message"] == f"Error trying to assume role {role_arn}"
            if err["Code"] != "BadRequestException" or not not_yet or attempt == 9:
                raise
            # A role created moments ago is not yet assumable by the service principal.
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _settle(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    """Polls a deployment until it reaches a terminal state, and returns it."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _DONE_STATES:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2)


def _served(acd, app_id: str, env_id: str, profile_id: str) -> bytes:
    """What a fresh configuration session is handed on its first read."""
    token = acd.start_configuration_session(
        ApplicationIdentifier=app_id,
        EnvironmentIdentifier=env_id,
        ConfigurationProfileIdentifier=profile_id,
    )["InitialConfigurationToken"]
    return acd.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()


def _served_once_converged(acd, ids: tuple, want: bytes, budget_s: float = 150.0) -> bytes:
    """Opens fresh sessions until one is handed ``want``; returns the last content seen."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        got = _served(acd, *ids)
        if got == want or time.monotonic() > deadline:
            return got
        # The data plane may keep handing out the previous deployment for a short while.
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Secrets Manager-backed profile serves the secret version a deployment names, not AWSCURRENT,
    so deploying the older VersionId hands clients its value and deploying the newer one switches it.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-code-samples-secrets-manager.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    secret_name = ctx.unique_name("sim2real-xsvc-acsec-")
    first_value = json.dumps({"tier": "blue", "limit": 17})
    second_value = json.dumps({"tier": "green", "limit": 42})

    created = sm.create_secret(
        Name=secret_name,
        SecretString=first_value,
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )
    secret_arn = created["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    arn_shape = (
        rf"arn:aws:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(secret_name)}-[A-Za-z0-9]{{6}}"
    )
    assert re.fullmatch(arn_shape, secret_arn), "CreateSecret returned an ARN not shaped as a secret ARN"
    first_version = created["VersionId"]
    assert _VERSION_ID.fullmatch(first_version), "CreateSecret returned a VersionId that is not a UUID"
    second_version = sm.put_secret_value(SecretId=secret_arn, SecretString=second_value)["VersionId"]
    assert _VERSION_ID.fullmatch(second_version), "PutSecretValue returned a VersionId that is not a UUID"
    assert second_version != first_version, "PutSecretValue returned the same VersionId again"

    stages = sm.describe_secret(SecretId=secret_arn)["VersionIdsToStages"]
    assert "AWSCURRENT" in stages[second_version], (
        f"the newer version should hold AWSCURRENT; stages are {stages!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-acrole-")
    role_arn = _make_reader_role(iam, role)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    _grant_read(iam, role, secret_arn)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acapp-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_application(ApplicationId=app_id), "ResourceNotFoundException"
    ))
    assert _APPCONFIG_ID.fullmatch(app_id), "CreateApplication returned an Id not 7 lowercase alphanumerics"
    env_id = ac.create_environment(ApplicationId=app_id, Name="secret-env", Tags=_TAG)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    assert _APPCONFIG_ID.fullmatch(env_id), "CreateEnvironment returned an Id not 7 lowercase alphanumerics"
    profile_id = _create_profile(
        ac,
        role_arn,
        ApplicationId=app_id,
        Name="secret-profile",
        LocationUri=f"secretsmanager://{secret_name}",
        Type="AWS.Freeform",
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    assert _APPCONFIG_ID.fullmatch(profile_id), (
        "CreateConfigurationProfile returned an Id not 7 lowercase alphanumerics"
    )
    read_back = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert read_back["LocationUri"] == f"secretsmanager://{secret_name}", (
        f"profile LocationUri reads back as {read_back.get('LocationUri')!r}"
    )
    assert read_back["RetrievalRoleArn"] == role_arn, "profile RetrievalRoleArn did not read back as set"

    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acds-"),
        DeploymentDurationInMinutes=0,
        GrowthFactor=100,
        FinalBakeTimeInMinutes=0,
        ReplicateTo="NONE",
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException",
    ))
    assert _APPCONFIG_ID.fullmatch(strategy_id), (
        "CreateDeploymentStrategy returned an Id not 7 lowercase alphanumerics"
    )

    request = dict(
        ApplicationId=app_id,
        EnvironmentId=env_id,
        DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id,
    )
    older = _settle(ac, app_id, env_id, ac.start_deployment(
        ConfigurationVersion=first_version, **request
    )["DeploymentNumber"])
    assert older["State"] == "COMPLETE", f"deploying the older version ended {older['State']!r}"
    assert older["ConfigurationVersion"] == first_version, (
        "the deployment does not record the VersionId it was asked to deploy"
    )
    ids = (app_id, env_id, profile_id)
    served_older = _served_once_converged(acd, ids, first_value.encode())
    assert served_older == first_value.encode(), (
        f"after deploying the older VersionId clients got {served_older!r}, expected {first_value!r}"
    )

    newer = _settle(ac, app_id, env_id, ac.start_deployment(
        ConfigurationVersion=second_version, **request
    )["DeploymentNumber"])
    assert newer["State"] == "COMPLETE", f"deploying the newer version ended {newer['State']!r}"
    served_newer = _served_once_converged(acd, ids, second_value.encode())
    assert served_newer == second_value.encode(), (
        f"after deploying the newer VersionId clients got {served_newer!r}, expected {second_value!r}"
    )

    history = [
        item["ConfigurationVersion"]
        for page in ac.get_paginator("list_deployments").paginate(
            ApplicationId=app_id, EnvironmentId=env_id
        )
        for item in page["Items"]
    ]
    assert sorted(history) == sorted([first_version, second_version]), (
        f"the environment's deployment history lists {len(history)} versions, expected the two deployed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
