"""start-deployment-naming-an-asymmetric-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-deployment-naming-an-asymmetric-key-rejected"
GROUP = "deployment-encryption"
SERVICES = ["appconfig"]


def _safe_delete(op, *already_gone: str):
    """Teardown around ``op``; any answer but the resource's not-found codes propagates."""

    def runner() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in already_gone:
                raise

    return runner


def _refused(op) -> tuple[str, str]:
    """``(code, message)`` from the error ``op`` raises; if ``op`` succeeds the check fails."""
    try:
        out = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused, it returned {out!r}")


def _pend_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; a refusal passes only when the key already awaits deletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
            if meta["KeyState"] == "PendingDeletion":
                return
        raise


def _wait_no_app(ac, app_id: str) -> None:
    """Block until the application is not found, so no key is retired under it."""
    end = time.monotonic() + 60.0
    while True:
        try:
            ac.get_application(ApplicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the application remained readable 60 s after deletion")
        time.sleep(2.0)


def _key(ctx, kms, **spec) -> str:
    """Create a key of this check with ``spec`` and return its ARN, retirement registered at once."""
    meta = kms.create_key(
        Description="sim2real deployment key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=meta["KeyId"]: _pend_key(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(meta['KeyId'])}",
        meta["Arn"],
    ), f"CreateKey returned {meta['Arn']!r}, off this account's key ARN form"
    return meta["Arn"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment naming an asymmetric RSA encryption key is refused and starts nothing, since
    deployed data is sealed with a symmetric customer key; the identical call with one completes.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-security.html
    """
    ac = ctx.client("appconfig")
    kms = ctx.client("kms")
    word = ctx.unique_name("sim2real-acak-")
    meta_tags = {"sim2real": CHECK}

    rsa_arn = _key(ctx, kms, KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    sym_arn = _key(ctx, kms)

    app_id = ac.create_application(Name=word, Tags=meta_tags)["Id"]
    ctx.on_cleanup(lambda a=app_id: _wait_no_app(ac, a))
    ctx.on_cleanup(_safe_delete(lambda a=app_id: ac.delete_application(ApplicationId=a),
                                "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), (
        f"the new application has id {app_id!r}, not 4 to 7 lowercase letters or digits"
    )
    env_id = ac.create_environment(ApplicationId=app_id, Name=f"{word}-env", Tags=meta_tags)["Id"]
    ctx.on_cleanup(_safe_delete(
        lambda a=app_id, e=env_id: ac.delete_environment(
            ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), (
        f"the new environment has id {env_id!r}, not 4 to 7 lowercase letters or digits"
    )
    profile_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=f"{word}-cfg", LocationUri="hosted",
        Type="AWS.Freeform", Tags=meta_tags,
    )["Id"]
    ctx.on_cleanup(_safe_delete(
        lambda a=app_id, p=profile_id: ac.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", profile_id), (
        f"the new configuration profile has id {profile_id!r}, not 4 to 7 lowercase letters or digits"
    )
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=b"window=30\n", ContentType="text/plain",
    )["VersionNumber"]
    ctx.on_cleanup(_safe_delete(
        lambda v=version: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=v),
        "ResourceNotFoundException"))
    strategy_id = ac.create_deployment_strategy(
        Name=f"{word}-whole", DeploymentDurationInMinutes=0, GrowthFactor=100.0,
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=meta_tags,
    )["Id"]
    ctx.on_cleanup(_safe_delete(
        lambda s=strategy_id: ac.delete_deployment_strategy(DeploymentStrategyId=s),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", strategy_id), (
        f"the new deployment strategy has id {strategy_id!r}, not 4 to 7 lowercase letters or digits"
    )

    base = {
        "ApplicationId": app_id, "EnvironmentId": env_id, "DeploymentStrategyId": strategy_id,
        "ConfigurationProfileId": profile_id, "ConfigurationVersion": str(version),
    }
    code, message = _refused(lambda: ac.start_deployment(KmsKeyIdentifier=rsa_arn, **base))
    # The KMS refusal of GenerateDataKey is relayed verbatim, request id included.
    head = (
        "You cannot generate a data key with an asymmetric CMK (Service: AWSKMS; Status Code: 400; "
        "Error Code: InvalidKeyUsageException; Request ID: "
    )
    assert code == "BadRequestException", f"the RSA key was refused with {code!r}: {message!r}"
    assert message.startswith(head) and message.endswith("; Proxy: null)"), (
        f"the RSA key was refused with message {message!r}"
    )
    seen = ac.list_deployments(ApplicationId=app_id, EnvironmentId=env_id)["Items"]
    assert seen == [], f"the refused deployment is listed: {seen!r}"

    number = ac.start_deployment(KmsKeyIdentifier=sym_arn, **base)["DeploymentNumber"]
    assert number == 1, f"the accepted deployment is numbered {number!r}"
    left = ctx.time_left()
    end = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 90.0)))
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            break
        if time.monotonic() > end:
            raise AssertionError(f"deployment {number} was {dep['State']!r} at its deadline")
        time.sleep(2.0)
    assert dep["State"] == "COMPLETE", f"the symmetric-key deployment ended {dep['State']!r}"
    assert dep.get("KmsKeyArn") == sym_arn, (
        f"the deployment reports KmsKeyArn {dep.get('KmsKeyArn')!r}, not the symmetric key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
