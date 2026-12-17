"""secret-profile-with-a-role-appconfig-cannot-assume-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'secret-profile-with-a-role-appconfig-cannot-assume-rejected'
GROUP = 'configuration-trust'
SERVICES = ['appconfig', 'secretsmanager']

_TAG = {"sim2real": "appconfig-secret-trust"}


def _delete_quietly_if_gone(fn, *gone: str):
    """Teardown wrapper: any error but the resource's own not-found codes propagates."""

    def inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return inner


def _refused_with(fn) -> tuple:
    """``(code, message)`` of the refusal; the check fails if ``fn`` succeeds."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused; AWS answered {value!r}")


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
    }]})


def _secret_reading_role(iam, name: str, trusted_service: str, secret_arn: str) -> str:
    """A role trusted by ``trusted_service`` that may read the one secret; returns its ARN."""
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(trusted_service),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    read = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn,
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="read", PolicyDocument=json.dumps(read))
    return arn


def _retire_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _create_once_assumable(ac, role_arn: str, **request) -> str:
    """CreateConfigurationProfile, retried only while AppConfig cannot assume the role yet."""
    backoff = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Message"] == f"Error trying to assume role {role_arn}"
            if err["Code"] != "BadRequestException" or not waiting or attempt == 9:
                raise
            # A trust policy written moments ago takes effect after IAM propagates it.
            time.sleep(backoff)
            backoff = min(backoff * 2, 20.0)
    raise AssertionError("unreachable")


def _profile_names(ac, app_id: str) -> list:
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(item["Name"] for page in pages for item in page["Items"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Secrets Manager profile whose retrieval role trusts another service is refused, as AppConfig
    must assume the role; a twin trusting AppConfig is accepted, and so is the first once trusted.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-iam-role.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-code-samples-secrets-manager.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    secret_name = ctx.unique_name("sim2real-xsvc-actrust-")
    secret_arn = sm.create_secret(
        Name=secret_name,
        SecretString=json.dumps({"flag": True}),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["ARN"]
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    trusted = ctx.unique_name("sim2real-xsvc-actrustok-")
    trusted_arn = _secret_reading_role(iam, trusted, "appconfig.amazonaws.com", secret_arn)
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: _retire_role(iam, trusted), "NoSuchEntity"))
    foreign = ctx.unique_name("sim2real-xsvc-actrustno-")
    foreign_arn = _secret_reading_role(iam, foreign, "lambda.amazonaws.com", secret_arn)
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: _retire_role(iam, foreign), "NoSuchEntity"))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-actrusta-"), Tags=_TAG)["Id"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: ac.delete_application(ApplicationId=app_id),
                                           "ResourceNotFoundException"))
    shape = dict(ApplicationId=app_id, LocationUri=f"secretsmanager://{secret_name}",
                 Type="AWS.Freeform", Tags=_TAG)

    control_id = _create_once_assumable(ac, trusted_arn, Name="trusted-role", **shape)
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=control_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))

    got = _refused_with(lambda: ac.create_configuration_profile(
        RetrievalRoleArn=foreign_arn, Name="foreign-role", **shape
    ))
    code, message = got
    assert code == "BadRequestException", (
        f"a retrieval role that does not trust AppConfig gave code {code!r}"
    )
    assert message.startswith("Error trying to assume role ") and message.endswith(f":role/{foreign}"), (
        f"the assume-role refusal is worded differently or names another role: {message!r}"
    )
    assert _profile_names(ac, app_id) == ["trusted-role"], (
        f"profiles listed after the refusal: {_profile_names(ac, app_id)!r}"
    )

    iam.update_assume_role_policy(RoleName=foreign, PolicyDocument=_trust("appconfig.amazonaws.com"))
    fixed_id = _create_once_assumable(ac, foreign_arn, Name="foreign-role", **shape)
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=fixed_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    read = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=fixed_id)
    assert read["RetrievalRoleArn"] == foreign_arn, "the accepted profile does not name its role"
    assert _profile_names(ac, app_id) == ["foreign-role", "trusted-role"], (
        f"profiles listed after trusting AppConfig: {_profile_names(ac, app_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
