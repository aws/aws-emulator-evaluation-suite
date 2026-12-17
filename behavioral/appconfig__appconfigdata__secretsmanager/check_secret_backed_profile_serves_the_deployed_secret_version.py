"""secret-backed-profile-serves-the-deployed-secret-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secret-backed-profile-serves-the-deployed-secret-version"
GROUP = "configuration-source"
SERVICES = ["appconfig", "appconfigdata", "secretsmanager"]

_LABEL = {"sim2real": "appconfig-secret-source-version"}
_FIRST = '{"palette": "amber", "retries": 2}'
_SECOND = '{"palette": "teal", "retries": 5}'
_DONE = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _items(pages):
    return [item for page in pages for item in page.get("Items", [])]


def _drop_application(ac, app_id):
    """Remove the application's profiles and environments, then the application."""
    for prof in _items(ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)):
        ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=prof["Id"], DeletionProtectionCheck="BYPASS"
        )
    for env in _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id)):
        ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env["Id"], DeletionProtectionCheck="BYPASS"
        )
    ac.delete_application(ApplicationId=app_id)


def _retrieval_role(ctx, iam, secret_arn):
    """A role AppConfig assumes, allowed only GetSecretValue on the one secret."""
    name = ctx.unique_name("sim2real-xsvc-acsec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "appconfig.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-one-secret", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-one-secret"),
            "NoSuchEntity",
        )
    )
    return arn


def _new_profile(ac, **kwargs):
    """CreateConfigurationProfile, waiting out a fresh role AppConfig cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(**kwargs)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message") or ""
            if err.get("Code") != "BadRequestException" or "assume" not in text.lower() or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _deploy(ac, app_id, env_id, strategy_id, profile_id, version):
    """Start a deployment and poll it to a terminal state; returns the final GetDeployment."""
    number = ac.start_deployment(
        ApplicationId=app_id,
        EnvironmentId=env_id,
        DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id,
        ConfigurationVersion=version,
        Tags=_LABEL,
    )["DeploymentNumber"]
    deadline = time.monotonic() + 240
    while True:
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if got["State"] in _DONE:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {got['State']!r} after 240 s")
        time.sleep(2.0)


def _served(acd, app_id, env_id, profile_id, want=None):
    """Bytes and content type a fresh session receives on its first poll.

    With ``want``, sessions are reopened with backoff until the served value converges on it,
    since a completed deployment reaches the data plane a little later.
    """
    delay = 2.0
    deadline = time.monotonic() + 180
    while True:
        token = acd.start_configuration_session(
            ApplicationIdentifier=app_id,
            EnvironmentIdentifier=env_id,
            ConfigurationProfileIdentifier=profile_id,
        )["InitialConfigurationToken"]
        answer = acd.get_latest_configuration(ConfigurationToken=token)
        got = answer["Configuration"].read().decode(), answer.get("ContentType")
        if want is None or got[0] == want or time.monotonic() > deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A freeform profile whose location is secretsmanager://<name> serves the secret version the
    deployment named: a newer AWSCURRENT value stays unserved until it is deployed itself.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/creating-feature-flags-and-configuration-data.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")

    secret_name = ctx.unique_name("sim2real-xsvc-acsrc-")
    created = sm.create_secret(
        Name=secret_name,
        SecretString=_FIRST,
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    first_version = created["VersionId"]
    role_arn = _retrieval_role(ctx, iam, created["ARN"])

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-app-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_application(ac, app_id), "ResourceNotFoundException"))
    env_id = ac.create_environment(ApplicationId=app_id, Name="consumers", Tags=_LABEL)["Id"]
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-now-"),
        DeploymentDurationInMinutes=0,
        GrowthFactor=100,
        FinalBakeTimeInMinutes=0,
        ReplicateTo="NONE",
        Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
            "ResourceNotFoundException",
        )
    )

    location = f"secretsmanager://{secret_name}"
    profile_id = _new_profile(
        ac,
        ApplicationId=app_id,
        Name="secret-sourced",
        LocationUri=location,
        RetrievalRoleArn=role_arn,
        Type="AWS.Freeform",
        Tags=_LABEL,
    )
    profile = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
    assert (profile["Type"], profile["LocationUri"]) == ("AWS.Freeform", location), (
        f"the profile must read back as a freeform profile at {location!r}; got "
        f"{(profile['Type'], profile['LocationUri'])!r}"
    )

    done = _deploy(ac, app_id, env_id, strategy_id, profile_id, first_version)
    assert done["State"] == "COMPLETE", f"the first deployment ended {done['State']!r}"
    assert (done["ConfigurationVersion"], done["ConfigurationLocationUri"]) == (
        first_version,
        location,
    ), (
        "the deployment must record the secret version and location it was given; got "
        f"{(done['ConfigurationVersion'] == first_version, done['ConfigurationLocationUri'])!r}"
    )
    body, content_type = _served(acd, app_id, env_id, profile_id, want=_FIRST)
    assert (body, content_type) == (_FIRST, "application/json"), (
        f"the environment must serve the first secret value as JSON; got {(body, content_type)!r}"
    )

    second_version = sm.put_secret_value(SecretId=secret_name, SecretString=_SECOND)["VersionId"]
    assert second_version != first_version, "PutSecretValue must mint a new version id"
    current = sm.get_secret_value(SecretId=secret_name)
    assert (current["VersionId"], current["SecretString"]) == (second_version, _SECOND), (
        "the new value must be the secret's AWSCURRENT version before the pinning is graded; "
        f"got current-is-new={current['VersionId'] == second_version}"
    )
    body, _ = _served(acd, app_id, env_id, profile_id)
    assert body == _FIRST, (
        f"an undeployed secret version must not reach consumers; a fresh session got {body!r}"
    )

    done = _deploy(ac, app_id, env_id, strategy_id, profile_id, second_version)
    assert done["State"] == "COMPLETE", f"the second deployment ended {done['State']!r}"
    body, content_type = _served(acd, app_id, env_id, profile_id, want=_SECOND)
    assert (body, content_type) == (_SECOND, "application/json"), (
        f"after deploying the new version consumers must get it; got {(body, content_type)!r}"
    )
    numbers = sorted(
        d["DeploymentNumber"]
        for d in _items(
            ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
        )
    )
    assert numbers == [1, 2], f"the environment must list exactly its two deployments; got {numbers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
