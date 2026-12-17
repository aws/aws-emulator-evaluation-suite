"""s3-deployment-through-a-role-without-get-object-version-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-deployment-through-a-role-without-get-object-version-rejected"
GROUP = "s3-source-permission"
SERVICES = ["appconfig", "s3"]

_LABEL = {"sim2real": "appconfig-s3-objversion"}
_OBJECT = "service/limits.json"
_BODY = b'{"burst": 40, "steady": 10}'
_DONE = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_APPCONFIG_ID = r"[a-z0-9]{4,7}"
# S3 documents a version ID as an opaque, URL-ready string of at most 1,024 bytes.
_S3_VERSION_ID = r"(?!null$)[!-~]{1,1024}"
# S3 answers a forbidden HEAD with no error body, so AppConfig relays only its status line.
_FORBIDDEN_FORMAT = (
    "An error occurred when calling the S3 GetObjectMetadata operation: Forbidden "
    "(Service: Amazon S3; Status Code: 403; Error Code: 403 Forbidden; "
    "Request ID: {rid}; S3 Extended Request ID: {xid}; Proxy: null)"
)
_HEAD_FORBIDDEN = re.compile(
    r"An error occurred when calling the S3 GetObjectMetadata operation: Forbidden "
    r"\(Service: Amazon S3; Status Code: 403; Error Code: 403 Forbidden; "
    r"Request ID: (?P<rid>[A-Za-z0-9]+); S3 Extended Request ID: (?P<xid>[A-Za-z0-9+/=]+); "
    r"Proxy: null\)"
)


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


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it has the form AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} came back as {value!r}"
    return value


def _request_ids(message: str) -> dict:
    """The request id and extended request id S3 minted for the relayed refusal."""
    ids = _HEAD_FORBIDDEN.search(message)
    return {"rid": ids["rid"], "xid": ids["xid"]} if ids else {"rid": "<absent>", "xid": "<absent>"}


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        gone = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
    s3.delete_bucket(Bucket=bucket)


def _wipe_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _grant(iam, role: str, name: str, actions: list, resource: str) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
    }))


def _make_profile(ac, role_arn: str, **request) -> str:
    """CreateConfigurationProfile, retried only while AppConfig cannot yet assume the role."""
    pause = 2.0
    for attempt in range(10):
        try:
            created = ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)
            return _shaped(created["Id"], _APPCONFIG_ID, "the configuration profile Id")
        except ClientError as exc:
            if exc.response["Error"]["Message"] != f"Error trying to assume role {role_arn}" or attempt == 9:
                raise
            # IAM gives no signal for when a new trust policy is in force.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _deploy(ac, request: dict, retry_on=None):
    """StartDeployment; returns its number, or ``(code, message)`` when refused.

    ``retry_on`` names a refusal to wait out while a new grant takes effect.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            return ac.start_deployment(**request)["DeploymentNumber"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if retry_on is None or not retry_on(got) or attempt == 9:
                return got
            # The grant is eventually consistent and exposes no readiness signal.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _final(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _DONE:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2)


def _numbers(ac, app_id: str, env_id: str) -> list:
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    return sorted(d["DeploymentNumber"] for p in pages for d in p["Items"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retrieval role holding s3:GetObject but not s3:GetObjectVersion can back a profile, yet a
    deployment of a named object version is refused; granting GetObjectVersion lets it complete.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-S3-source.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    bucket = ctx.unique_name("sim2real-xsvc-acobjv-").lower()
    kwargs = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=_BODY).get("VersionId")
    _shaped(version, _S3_VERSION_ID, "the version id the versioned bucket minted")

    role = ctx.unique_name("sim2real-xsvc-acobjvr-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _wipe_role(iam, role), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "the role ARN")
    partition = role_arn.split(":")[1]
    object_arn = f"arn:{partition}:s3:::{bucket}/{_OBJECT}"
    _grant(iam, role, "locate", ["s3:GetBucketLocation"], f"arn:{partition}:s3:::{bucket}")
    _grant(iam, role, "read-current", ["s3:GetObject"], object_arn)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acobjva-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    _shaped(app_id, _APPCONFIG_ID, "the application Id")
    profile_id = _make_profile(ac, role_arn, ApplicationId=app_id, Name="limits",
                               LocationUri=f"s3://{bucket}/{_OBJECT}", Type="AWS.Freeform",
                               Tags=_LABEL)
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    env_id = ac.create_environment(ApplicationId=app_id, Name="canary", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    _shaped(env_id, _APPCONFIG_ID, "the environment Id")
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acobjvs-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    _shaped(strategy_id, _APPCONFIG_ID, "the deployment strategy Id")

    request = dict(ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
                   ConfigurationProfileId=profile_id, ConfigurationVersion=version)
    refused = _deploy(ac, request)
    assert isinstance(refused, tuple), f"the deployment without GetObjectVersion started: {refused!r}"
    assert refused == ("BadRequestException", _FORBIDDEN_FORMAT.format(**_request_ids(refused[1]))), (
        f"the deployment without GetObjectVersion gave {refused!r}"
    )
    before = _numbers(ac, app_id, env_id)
    assert before == [], f"deployments recorded after the refusal: {before!r}"

    _grant(iam, role, "read-versions", ["s3:GetObjectVersion"], object_arn)
    number = _deploy(ac, request, retry_on=lambda got: got == (
        "BadRequestException", _FORBIDDEN_FORMAT.format(**_request_ids(got[1]))
    ))
    assert number == 1, f"the deployment after granting GetObjectVersion gave {number!r}"
    dep = _final(ac, app_id, env_id, number)
    assert (dep["State"], dep["ConfigurationVersion"]) == ("COMPLETE", version), (
        f"the granted deployment ended {dep['State']!r} at version {dep['ConfigurationVersion']!r}"
    )
    listed = _numbers(ac, app_id, env_id)
    assert listed == [number], f"deployments listed after the grant: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
