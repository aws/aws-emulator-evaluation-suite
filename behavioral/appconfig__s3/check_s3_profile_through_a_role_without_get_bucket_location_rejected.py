"""s3-profile-through-a-role-without-get-bucket-location-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-profile-through-a-role-without-get-bucket-location-rejected"
GROUP = "s3-source-permission"
SERVICES = ["appconfig", "s3"]

_LABEL = {"sim2real": "appconfig-s3-location"}
_PATH = "app/feature-gates.json"
_PAYLOAD = b'{"checkout-v2": false, "search-cache": true}'
_TERMINUS = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_APPCONFIG_ID = r"[a-z0-9]{4,7}"
# S3 documents a version ID as an opaque, URL-ready string of at most 1,024 bytes.
_S3_VERSION_ID = r"(?!null$)[!-~]{1,1024}"
# S3's identity-policy denial of GetBucketLocation to AppConfig's session on the role.
_DENIAL = (
    "An error occurred when calling the S3 GetBucketLocation operation: User: "
    "arn:{partition}:sts::{account}:assumed-role/{role}/AwsAppConfig-ConfigurationRetriever "
    'is not authorized to perform: s3:GetBucketLocation on resource: "arn:{partition}:s3:::{bucket}" '
    "because no identity-based policy allows the s3:GetBucketLocation action "
    "(Service: Amazon S3; Status Code: 403; Error Code: AccessDenied; Request ID: {rid}; "
    "S3 Extended Request ID: {xid}; Proxy: null)"
)
_TAIL = re.compile(
    r"Request ID: (?P<rid>[A-Za-z0-9]+); S3 Extended Request ID: (?P<xid>[A-Za-z0-9+/=]+); Proxy: null\)$"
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


def _ids_in(message: str) -> dict:
    """The request id and extended request id S3 sent with the relayed denial."""
    tail = _TAIL.search(message)
    return {"rid": tail["rid"], "xid": tail["xid"]} if tail else {"rid": "<none>", "xid": "<none>"}


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        listed = [{"Key": x["Key"], "VersionId": x["VersionId"]}
                  for x in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed})
    s3.delete_bucket(Bucket=bucket)


def _purge_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _put_grant(iam, role: str, name: str, actions: list, resource: str) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
    }))


def _profile_attempt(ac, role_arn: str, waits_on=None, **request):
    """CreateConfigurationProfile; the new Id, or ``(code, message)`` once it stays refused.

    Waits out a role AppConfig cannot assume yet, and the refusal ``waits_on`` matches when given.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            created = ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)
            return _shaped(created["Id"], _APPCONFIG_ID, "the configuration profile Id")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            pending = got[1] == f"Error trying to assume role {role_arn}" or (
                waits_on is not None and waits_on(got)
            )
            if not pending or attempt == 9:
                return got
            # New roles and grants become effective with no signal to poll.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _profiles(ac, app_id: str) -> list:
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(i["Name"] for p in pages for i in p["Items"])


def _until_terminus(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _TERMINUS:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A retrieval role without s3:GetBucketLocation is refused with S3's denial of that action; once
    it is granted, a role still lacking s3:ListAllMyBuckets backs the profile and its deployment.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-S3-source.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    bucket = ctx.unique_name("sim2real-xsvc-acloc-").lower()
    constraint = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **constraint)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=bucket, Key=_PATH, Body=_PAYLOAD).get("VersionId")
    _shaped(version, _S3_VERSION_ID, "the version id the versioned bucket minted")

    role = ctx.unique_name("sim2real-xsvc-aclocr-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _purge_role(iam, role), "NoSuchEntity"))
    _shaped(role_arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", "the role ARN")
    partition = role_arn.split(":")[1]
    _put_grant(iam, role, "objects", ["s3:GetObject", "s3:GetObjectVersion"],
               f"arn:{partition}:s3:::{bucket}/{_PATH}")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acloca-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    _shaped(app_id, _APPCONFIG_ID, "the application Id")
    request = dict(ApplicationId=app_id, Name="feature-gates", LocationUri=f"s3://{bucket}/{_PATH}",
                   Type="AWS.Freeform", Tags=_LABEL)

    def _expected(got):
        return ("BadRequestException", _DENIAL.format(
            partition=partition, account=ctx.account, role=role, bucket=bucket, **_ids_in(got[1])))

    refused = _profile_attempt(ac, role_arn, **request)
    if isinstance(refused, str):
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=refused, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException",
        ))
    assert isinstance(refused, tuple), f"the role without GetBucketLocation was accepted: {refused!r}"
    known = dict(partition=partition, account=ctx.account, role=role, bucket=bucket)
    assert refused == ("BadRequestException", _DENIAL.format(**known, **_ids_in(refused[1]))), (
        f"the role without GetBucketLocation gave {refused!r}"
    )
    listed = _profiles(ac, app_id)
    assert listed == [], f"profiles listed after the refusal: {listed!r}"

    _put_grant(iam, role, "bucket", ["s3:GetBucketLocation"], f"arn:{partition}:s3:::{bucket}")
    granted = _profile_attempt(ac, role_arn, waits_on=lambda got: got == _expected(got), **request)
    assert isinstance(granted, str), f"the same request after granting GetBucketLocation gave {granted!r}"
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=granted, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    listed = _profiles(ac, app_id)
    assert listed == ["feature-gates"], f"profiles listed after the grant: {listed!r}"
    actions = sorted(
        action
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]
        for statement in iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]["Statement"]
        for action in statement["Action"]
    )
    assert actions == ["s3:GetBucketLocation", "s3:GetObject", "s3:GetObjectVersion"], (
        f"the accepted role holds other actions: {actions!r}"
    )

    env_id = ac.create_environment(ApplicationId=app_id, Name="preview", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    _shaped(env_id, _APPCONFIG_ID, "the environment Id")
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-aclocs-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
                             "ResourceNotFoundException"))
    _shaped(strategy_id, _APPCONFIG_ID, "the deployment strategy Id")
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=granted, ConfigurationVersion=version,
    )["DeploymentNumber"]
    assert number == 1, f"the first deployment to a new environment was numbered {number!r}"
    dep = _until_terminus(ac, app_id, env_id, number)
    assert (dep["State"], dep["ConfigurationVersion"]) == ("COMPLETE", version), (
        f"deploying through the role without ListAllMyBuckets ended {dep['State']!r} "
        f"at {dep['ConfigurationVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
