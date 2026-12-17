"""secret-profile-through-a-role-without-get-secret-value-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'secret-profile-through-a-role-without-get-secret-value-rejected'
GROUP = 'configuration-permission'
SERVICES = ['appconfig', 'secretsmanager']

_TAG = {"sim2real": "appconfig-secret-permission"}
_ENDED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
# AppConfig relays Secrets Manager's denial of its retrieval session inside its own message.
_DENIED_ACTION = "is not authorized to perform: secretsmanager:GetSecretValue on resource: "
_DENIED_CODE = "(Service: AWSSecretsManager; Status Code: 400; Error Code: AccessDeniedException;"
_VERSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PROFILE_ID = re.compile(r"[a-z0-9]{7}")


def _guarded(remove, *missing_codes: str):
    """A cleanup callable: raises unless the error is one of the resource's not-found codes."""

    def do() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return do


def _trust_appconfig() -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "appconfig.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]})


def _role_with(iam, name: str, secret_arn: str, action: str) -> str:
    """A role AppConfig can assume, allowed exactly one Secrets Manager action on one secret."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust_appconfig(),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    _allow(iam, name, secret_arn, action)
    return arn


def _allow(iam, role: str, secret_arn: str, action: str) -> None:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": action, "Resource": secret_arn,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="secret-access", PolicyDocument=json.dumps(doc))


def _dispose_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _relays_get_secret_denial(message: str) -> bool:
    return _DENIED_ACTION in message and _DENIED_CODE in message


def _attempt_profile(ac, role_arn: str, settle_on=None, **request):
    """CreateConfigurationProfile while IAM settles: retries the not-yet-assumable answer and, when
    ``settle_on`` is set, a message it accepts too; returns the profile id or the final ``(code, message)``.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            seen = (err["Code"], err["Message"])
            settling = (
                err["Message"] == f"Error trying to assume role {role_arn}"
                or (settle_on is not None and settle_on(err["Message"]))
            )
            if err["Code"] != "BadRequestException" or not settling or attempt == 9:
                return seen
            # IAM exposes no signal for when a new role or grant takes effect.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _profile_names(ac, app_id: str) -> list:
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(item["Name"] for page in pages for item in page["Items"])


def _until_ended(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> str:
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AppConfig reads the secret as its retrieval role when a profile is created, so a role that may
    only describe it is refused with Secrets Manager's denial; once granted, the same request works.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-iam-role.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    secret_name = ctx.unique_name("sim2real-xsvc-acperm-")
    secret = sm.create_secret(
        Name=secret_name,
        SecretString=json.dumps({"endpoint": "internal", "pool": 4}),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )
    secret_arn, version = secret["ARN"], secret["VersionId"]
    ctx.on_cleanup(_guarded(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    assert _VERSION_ID.fullmatch(version), "CreateSecret returned a VersionId that is not a UUID"

    reader = ctx.unique_name("sim2real-xsvc-acpermok-")
    reader_arn = _role_with(iam, reader, secret_arn, "secretsmanager:GetSecretValue")
    ctx.on_cleanup(_guarded(lambda: _dispose_role(iam, reader), "NoSuchEntity"))
    viewer = ctx.unique_name("sim2real-xsvc-acpermno-")
    viewer_arn = _role_with(iam, viewer, secret_arn, "secretsmanager:DescribeSecret")
    ctx.on_cleanup(_guarded(lambda: _dispose_role(iam, viewer), "NoSuchEntity"))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acperma-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_guarded(lambda: ac.delete_application(ApplicationId=app_id),
                            "ResourceNotFoundException"))
    shape = dict(ApplicationId=app_id, LocationUri=f"secretsmanager://{secret_name}",
                 Type="AWS.Freeform", Tags=_TAG)

    allowed_id = _attempt_profile(ac, reader_arn, None, Name="via-reader", **shape)
    assert _PROFILE_ID.fullmatch(str(allowed_id)), (
        f"the role with GetSecretValue was not given a 7-character profile Id: {allowed_id!r}"
    )
    ctx.on_cleanup(_guarded(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=allowed_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))

    got = _attempt_profile(ac, viewer_arn, None, Name="via-viewer", **shape)
    if isinstance(got, str):
        ctx.on_cleanup(_guarded(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=got, DeletionProtectionCheck="BYPASS"
            ),
            "ResourceNotFoundException",
        ))
    assert isinstance(got, tuple), f"a retrieval role without GetSecretValue was accepted: {got!r}"
    code, message = got
    assert code == "BadRequestException", (
        f"a retrieval role without GetSecretValue gave code {code!r}"
    )
    assert (
        message.startswith("User: arn:aws:sts::")
        and message.endswith("; Proxy: null)")
    ), f"the relayed denial is framed differently: {message!r}"
    assert _relays_get_secret_denial(message), (
        f"the refusal does not relay Secrets Manager's GetSecretValue denial: {message!r}"
    )
    assert f"assumed-role/{viewer}/" in message, "the relayed denial names another retrieval role"
    assert _profile_names(ac, app_id) == ["via-reader"], (
        f"profiles listed after the refusal: {_profile_names(ac, app_id)!r}"
    )

    _allow(iam, viewer, secret_arn, "secretsmanager:GetSecretValue")
    granted_id = _attempt_profile(ac, viewer_arn, _relays_get_secret_denial, Name="via-viewer", **shape)
    assert _PROFILE_ID.fullmatch(str(granted_id)), (
        f"the same request after the grant gave no 7-character profile Id: {granted_id!r}"
    )
    ctx.on_cleanup(_guarded(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=granted_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    assert _profile_names(ac, app_id) == ["via-reader", "via-viewer"], (
        f"profiles listed after the grant: {_profile_names(ac, app_id)!r}"
    )

    env_id = ac.create_environment(ApplicationId=app_id, Name="prod", Tags=_TAG)["Id"]
    ctx.on_cleanup(_guarded(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acperms-"),
        DeploymentDurationInMinutes=0, GrowthFactor=100, FinalBakeTimeInMinutes=0,
        ReplicateTo="NONE", Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(_guarded(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                            "ResourceNotFoundException"))
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=granted_id, ConfigurationVersion=version,
    )["DeploymentNumber"]
    state = _until_ended(ac, app_id, env_id, number)
    assert state == "COMPLETE", f"deploying through the newly granted role ended {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
