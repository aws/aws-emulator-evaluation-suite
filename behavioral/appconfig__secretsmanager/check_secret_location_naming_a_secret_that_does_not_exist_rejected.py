"""secret-location-naming-a-secret-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secret-location-naming-a-secret-that-does-not-exist-rejected"
GROUP = "retrieval-role"
SERVICES = ["appconfig", "secretsmanager"]

_LABEL = {"sim2real": CHECK}
_PROFILE = re.compile(r"[a-z0-9]{7}")
_VERSION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reader_role(iam, name: str, secret_prefix_arn: str) -> str:
    """A role AppConfig may assume that reads every secret under the check's own name prefix."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"],
        "Resource": f"{secret_prefix_arn}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-secrets", PolicyDocument=json.dumps(policy))
    return arn


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _create_profile(ac, **request):
    """Profile id, or (code, message) when refused."""
    try:
        return ac.create_configuration_profile(**request)["Id"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _settled(ac, keep_waiting, **request) -> str:
    """Create a profile, retrying with a bounded backoff while keep_waiting(refusal) holds."""
    pause = 1.0
    for _ in range(10):
        got = _create_profile(ac, **request)
        if isinstance(got, str):
            return got
        assert keep_waiting(got), f"the profile request was refused: {got!r}"
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"the profile request is still refused: {got!r}")


def _profile_names(ac, app_id: str) -> list:
    names = []
    for page in ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id):
        names.extend(item["Name"] for item in page["Items"])
    return sorted(names)


_ENDED = {"COMPLETE", "ROLLED_BACK", "REVERTED"}


def _until_ended(ac, app_id: str, env_id: str, number: int, left) -> dict:
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if got["State"] in _ENDED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {got['State']!r} after {budget}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationProfile reads a secretsmanager://<name> location through the retrieval
    role, so a name no secret has is refused with ResourceNotFoundException and lists nothing;
    once that secret exists, the same request is accepted and its version deploys.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    prefix = ctx.unique_name("sim2real-xsvc-acsn-")
    existing = f"{prefix}-kept"
    missing = f"{prefix}-later"
    kept = sm.create_secret(Name=existing, SecretString=json.dumps({"tier": "gold"}),
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=kept["ARN"], ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(existing)}-[A-Za-z0-9]{{6}}", kept["ARN"]), (
        f"the kept secret's ARN is shaped {kept['ARN']!r}")
    prefix_arn = kept["ARN"][: kept["ARN"].index(":secret:") + len(":secret:")] + prefix

    role = ctx.unique_name("sim2real-xsvc-acsnr-")
    role_arn = _reader_role(iam, role, prefix_arn)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acsna-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(app_id), f"the application got an Id shaped {app_id!r}"
    shape = dict(ApplicationId=app_id, Type="AWS.Freeform", RetrievalRoleArn=role_arn, Tags=_LABEL)

    control = _settled(ac, lambda got: got[0] == "BadRequestException", Name="kept",
                       LocationUri=f"secretsmanager://{existing}", **shape)
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=control,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(control), f"the existing secret's profile Id is shaped {control!r}"

    got = _create_profile(ac, Name="later", LocationUri=f"secretsmanager://{missing}", **shape)
    if isinstance(got, str):
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=got,
                                                    DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
    not_found = ("ResourceNotFoundException", f"Secret secretsmanager://{missing} not found")
    assert got == not_found, f"a location naming a secret that does not exist gave {got!r}"
    names = _profile_names(ac, app_id)
    assert names == ["kept"], f"profiles listed after the refusal: {names!r}"

    later = sm.create_secret(Name=missing, SecretString=json.dumps({"tier": "silver"}),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=later["ARN"], ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    assert _VERSION.fullmatch(later["VersionId"]), (
        f"the later secret's VersionId is shaped {later['VersionId']!r}")
    created = _settled(ac, lambda refused: refused == not_found, Name="later",
                       LocationUri=f"secretsmanager://{missing}", **shape)
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=created,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(created), f"the later secret's profile Id is shaped {created!r}"
    names = _profile_names(ac, app_id)
    assert names == ["kept", "later"], f"profiles listed once the secret exists: {names!r}"

    env_id = ac.create_environment(ApplicationId=app_id, Name="live", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(env_id), f"the environment got an Id shaped {env_id!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acsns-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(strategy), f"the deployment strategy got an Id shaped {strategy!r}"
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy,
        ConfigurationProfileId=created, ConfigurationVersion=later["VersionId"], Tags=_LABEL,
    )["DeploymentNumber"]
    assert number == 1, f"the first deployment in the environment is numbered {number!r}"
    done = _until_ended(ac, app_id, env_id, number, ctx.time_left())
    assert (done["State"], done["ConfigurationVersion"] == later["VersionId"]) == ("COMPLETE", True), (
        f"deploying the later secret ended {done['State']!r}, at its own version: "
        f"{done['ConfigurationVersion'] == later['VersionId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
