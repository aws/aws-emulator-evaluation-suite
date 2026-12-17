"""cmk-encrypted-s3-object-deployment-without-kms-key-identifier-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-encrypted-s3-object-deployment-without-kms-key-identifier-rejected"
GROUP = "s3-source-encryption"
SERVICES = ["appconfig", "s3"]

_LABEL = {"sim2real": "appconfig-s3-cmk"}
_SEALED_KEY = "sealed/settings.json"
_PLAIN_KEY = "plain/settings.json"
_SEALED_DOC = b'{"tier": "gold", "retries": 3}'
_PLAIN_DOC = b'{"tier": "bronze", "retries": 1}'
_NEEDS_KEY = (
    "KmsKeyIdentifier required when deploying an S3 Object that is encrypted with a customer "
    "managed key (CMK)"
)
_SETTLED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_APPCONFIG_ID = r"[a-z0-9]{4,7}"
# S3 documents a version ID as an opaque, URL-ready string of at most 1,024 bytes.
_S3_VERSION_ID = r"(?!null$)[!-~]{1,1024}"


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it has the form AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} came back as {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_key(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        raise AssertionError(f"key left in state {state!r} after scheduling its deletion")


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _profile(ac, role_arn: str, **request) -> str:
    """CreateConfigurationProfile, retried only while AppConfig cannot yet assume the new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            created = ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)
            return _shaped(created["Id"], _APPCONFIG_ID, "the configuration profile Id")
        except ClientError as exc:
            if exc.response["Error"]["Message"] != f"Error trying to assume role {role_arn}" or attempt == 9:
                raise
            # IAM has no readiness signal for a freshly created role's trust.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _refusal(call):
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: deployment {answer.get('DeploymentNumber')!r}")


def _settle(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if got["State"] in _SETTLED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {got['State']!r} after {budget_s}s")
        time.sleep(2)


def _deployment_versions(ac, app_id: str, env_id: str) -> dict:
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    return {d["DeploymentNumber"]: d["ConfigurationVersion"] for p in pages for d in p["Items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deploying an S3 object version sealed with a customer managed key is refused unless the
    deployment names a KmsKeyIdentifier; an SSE-S3 object deploys without one.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-deploying.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    # The key is retired last, after the bucket, the profile and the environment that use it.
    key_arn = kms.create_key(
        Description="sim2real configuration sealing key",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _LABEL.items()],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_key(kms, key_arn), "NotFoundException"))
    _shaped(key_arn, rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                     r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "the key ARN")

    bucket = ctx.unique_name("sim2real-xsvc-accmk-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    sealed = s3.put_object(Bucket=bucket, Key=_SEALED_KEY, Body=_SEALED_DOC,
                           ServerSideEncryption="aws:kms", SSEKMSKeyId=key_arn)
    assert (sealed["ServerSideEncryption"], sealed["SSEKMSKeyId"]) == ("aws:kms", key_arn), (
        f"the sealed object was stored as {sealed.get('ServerSideEncryption')!r} "
        f"under key {sealed.get('SSEKMSKeyId')!r}"
    )
    _shaped(sealed.get("VersionId"), _S3_VERSION_ID, "the sealed object's version id")
    plain = s3.put_object(Bucket=bucket, Key=_PLAIN_KEY, Body=_PLAIN_DOC,
                          ServerSideEncryption="AES256")
    assert plain["ServerSideEncryption"] == "AES256", (
        f"the plain object was stored as {plain.get('ServerSideEncryption')!r}"
    )
    _shaped(plain.get("VersionId"), _S3_VERSION_ID, "the plain object's version id")

    role = ctx.unique_name("sim2real-xsvc-accmkr-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "the role ARN")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="read-sealed-config", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation",
             "Resource": f"arn:{partition}:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn},
        ],
    }))

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-accmka-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    _shaped(app_id, _APPCONFIG_ID, "the application Id")
    profiles = {}
    for label, key in (("plain", _PLAIN_KEY), ("sealed", _SEALED_KEY)):
        pid = _profile(ac, role_arn, ApplicationId=app_id, Name=label,
                       LocationUri=f"s3://{bucket}/{key}", Type="AWS.Freeform", Tags=_LABEL)
        ctx.on_cleanup(_teardown(
            lambda pid=pid: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=pid, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException",
        ))
        profiles[label] = pid

    env_id = ac.create_environment(ApplicationId=app_id, Name="live", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    _shaped(env_id, _APPCONFIG_ID, "the environment Id")
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-accmks-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    _shaped(strategy_id, _APPCONFIG_ID, "the deployment strategy Id")
    base = dict(ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id)

    first = ac.start_deployment(ConfigurationProfileId=profiles["plain"],
                                ConfigurationVersion=plain["VersionId"], **base)
    assert first["DeploymentNumber"] == 1, (
        f"the first deployment to a new environment was numbered {first['DeploymentNumber']!r}"
    )
    first = _settle(ac, app_id, env_id, first["DeploymentNumber"])
    assert first["State"] == "COMPLETE", f"the SSE-S3 object deployment ended {first['State']!r}"

    sealed_request = dict(ConfigurationProfileId=profiles["sealed"],
                          ConfigurationVersion=sealed["VersionId"], **base)
    refused = _refusal(lambda: ac.start_deployment(**sealed_request))
    assert refused == ("BadRequestException", _NEEDS_KEY), (
        f"deploying the sealed object with no KmsKeyIdentifier gave {refused!r}"
    )
    history = _deployment_versions(ac, app_id, env_id)
    assert history == {first["DeploymentNumber"]: plain["VersionId"]}, (
        f"deployments recorded after the refusal: {sorted(history)!r}"
    )

    second = ac.start_deployment(KmsKeyIdentifier=key_arn, **sealed_request)
    assert second["DeploymentNumber"] == 2, (
        f"the deployment after one completed and one refused was numbered {second['DeploymentNumber']!r}"
    )
    second = _settle(ac, app_id, env_id, second["DeploymentNumber"])
    assert second["State"] == "COMPLETE", (
        f"the sealed object deployment naming its key ended {second['State']!r}"
    )
    assert (second["ConfigurationVersion"], second["KmsKeyArn"]) == (sealed["VersionId"], key_arn), (
        "the sealed deployment recorded another version or key: "
        f"same version {second.get('ConfigurationVersion') == sealed['VersionId']!r}, "
        f"same key {second.get('KmsKeyArn') == key_arn!r}"
    )
    history = _deployment_versions(ac, app_id, env_id)
    assert sorted(history.values()) == sorted([plain["VersionId"], sealed["VersionId"]]), (
        f"the environment does not list exactly the two deployments: {len(history)} listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
