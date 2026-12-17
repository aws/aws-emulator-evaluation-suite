"""s3-profile-on-an-unversioned-bucket-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-profile-on-an-unversioned-bucket-rejected"
GROUP = "s3-source-versioning"
SERVICES = ["appconfig", "s3"]

_LABEL = {"sim2real": "appconfig-s3-unversioned"}
_KEY = "flags/runtime.json"
_DOC = b'{"maxConnections": 12, "region-aware": true}'
_NO_VERSION_ID = (
    "S3 Object must have a version ID.  Please enable Bucket versioning, then upload the object again"
)
_FINISHED = ("COMPLETE", "ROLLED_BACK", "REVERTED")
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


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-acunv-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)
    return name


def _drain_and_drop(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": item["Key"], "VersionId": item["VersionId"]}
            for item in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reader_role(ctx, iam, buckets: list) -> str:
    """A role AppConfig assumes that may locate the buckets and read any version of their objects."""
    role = ctx.unique_name("sim2real-xsvc-acunvr-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "appconfig.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    _shaped(arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "the role ARN")
    partition = arn.split(":")[1]
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetBucketLocation",
             "Resource": [f"arn:{partition}:s3:::{b}" for b in buckets]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": [f"arn:{partition}:s3:::{b}/{_KEY}" for b in buckets]},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-config", PolicyDocument=json.dumps(grants))
    return arn


def _create_profile(ac, role_arn: str, **request):
    """CreateConfigurationProfile, waiting out a role AppConfig cannot assume yet.

    Returns the profile Id, or ``(code, message)`` for any other refusal.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            created = ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)
            return _shaped(created["Id"], _APPCONFIG_ID, "the configuration profile Id")
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            if message != f"Error trying to assume role {role_arn}" or attempt == 9:
                return code, message
            # A new role exposes no signal for when AppConfig may assume it.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _profile_names(ac, app_id: str) -> list:
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(item["Name"] for page in pages for item in page["Items"])


def _deployment_end(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        seen = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if seen["State"] in _FINISHED:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {seen['State']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A profile naming an object in a bucket without versioning is refused for lacking a version ID;
    once versioning is on and the object is written again, the identical request is accepted.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-S3-source.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    versioned = _new_bucket(ctx, s3)
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, versioned), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=versioned, VersioningConfiguration={"Status": "Enabled"})
    plain = _new_bucket(ctx, s3)
    ctx.on_cleanup(_teardown(lambda: _drain_and_drop(s3, plain), "NoSuchBucket"))

    twin_version = s3.put_object(Bucket=versioned, Key=_KEY, Body=_DOC).get("VersionId")
    _shaped(twin_version, _S3_VERSION_ID, "the version id of an object in a versioned bucket")
    plain_put = s3.put_object(Bucket=plain, Key=_KEY, Body=_DOC)
    assert "VersionId" not in plain_put, (
        f"a bucket that never had versioning returned a version id: {plain_put.get('VersionId')!r}"
    )

    role_arn = _reader_role(ctx, iam, [versioned, plain])

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acunva-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    _shaped(app_id, _APPCONFIG_ID, "the application Id")

    control_id = _create_profile(
        ac, role_arn, ApplicationId=app_id, Name="versioned-source",
        LocationUri=f"s3://{versioned}/{_KEY}", Type="AWS.Freeform", Tags=_LABEL,
    )
    assert isinstance(control_id, str), (
        f"the profile on the versioned bucket was refused: {control_id!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=control_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))

    request = dict(ApplicationId=app_id, Name="plain-source",
                   LocationUri=f"s3://{plain}/{_KEY}", Type="AWS.Freeform", Tags=_LABEL)
    refused = _create_profile(ac, role_arn, **request)
    if isinstance(refused, str):
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=refused, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException",
        ))
    assert refused == ("BadRequestException", _NO_VERSION_ID), (
        f"a profile on an object without a version id gave {refused!r}"
    )
    listed = _profile_names(ac, app_id)
    assert listed == ["versioned-source"], f"profiles listed after the refusal: {listed!r}"

    s3.put_bucket_versioning(Bucket=plain, VersioningConfiguration={"Status": "Enabled"})
    rewritten = s3.put_object(Bucket=plain, Key=_KEY, Body=_DOC).get("VersionId")
    _shaped(rewritten, _S3_VERSION_ID, "the version id of the rewrite after enabling versioning")

    accepted = _create_profile(ac, role_arn, **request)
    assert isinstance(accepted, str), (
        f"the same profile request after versioning and a rewrite was refused: {accepted!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=accepted, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    listed = _profile_names(ac, app_id)
    assert listed == ["plain-source", "versioned-source"], (
        f"profiles listed after the accepted retry: {listed!r}"
    )

    env_id = ac.create_environment(ApplicationId=app_id, Name="staging", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    _shaped(env_id, _APPCONFIG_ID, "the environment Id")
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acunvs-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    _shaped(strategy_id, _APPCONFIG_ID, "the deployment strategy Id")
    started = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=accepted, ConfigurationVersion=rewritten,
    )
    assert started["DeploymentNumber"] == 1, (
        f"the first deployment to a new environment was numbered {started['DeploymentNumber']!r}"
    )
    ended = _deployment_end(ac, app_id, env_id, started["DeploymentNumber"])
    assert (ended["State"], ended["ConfigurationVersion"]) == ("COMPLETE", rewritten), (
        f"deploying the rewritten object version ended {ended['State']!r} "
        f"at version {ended['ConfigurationVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
