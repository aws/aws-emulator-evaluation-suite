"""s3-profile-through-a-role-without-get-object-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-profile-through-a-role-without-get-object-rejected"
GROUP = "s3-source-permission"
SERVICES = ["appconfig", "s3"]

_LABEL = {"sim2real": "appconfig-s3-getobject"}
_OBJECT = "routing/weights.json"
_CONTENT = b'{"blue": 80, "green": 20}'
_OVER = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_APPCONFIG_ID = r"[a-z0-9]{4,7}"
# S3 documents a version ID as an opaque, URL-ready string of at most 1,024 bytes.
_S3_VERSION_ID = r"(?!null$)[!-~]{1,1024}"
_HEAD_DENIED = (
    "An error occurred when calling the S3 GetObjectMetadata operation: Forbidden "
    "(Service: Amazon S3; Status Code: 403; Error Code: 403 Forbidden; "
    "Request ID: {0}; S3 Extended Request ID: {1}; Proxy: null)"
)
_IDS = re.compile(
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


def _sent_ids(message: str) -> tuple:
    """The request id and extended request id S3 sent with the relayed refusal."""
    found = _IDS.search(message)
    return (found["rid"], found["xid"]) if found else ("<none>", "<none>")


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        entries = [{"Key": e["Key"], "VersionId": e["VersionId"]}
                   for e in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if entries:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": entries})
    s3.delete_bucket(Bucket=bucket)


def _clear_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _allow(iam, role: str, name: str, actions: list, resource: str) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
    }))


def _try_profile(ac, role_arn: str, settling=None, **request):
    """CreateConfigurationProfile; the new Id, or ``(code, message)`` once it stays refused.

    A role AppConfig cannot assume yet is always waited out, and so is ``settling`` when given.
    """
    pause = 2.0
    for attempt in range(10):
        try:
            created = ac.create_configuration_profile(RetrievalRoleArn=role_arn, **request)
            return _shaped(created["Id"], _APPCONFIG_ID, "the configuration profile Id")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            waiting = got[1] == f"Error trying to assume role {role_arn}" or (
                settling is not None and settling(got)
            )
            if not waiting or attempt == 9:
                return got
            # Role trust and grants take effect with no signal to poll.
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _names(ac, app_id: str) -> list:
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    return sorted(i["Name"] for p in pages for i in p["Items"])


def _wait_over(ac, app_id: str, env_id: str, number: int, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _OVER:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AppConfig reads the S3 object's metadata as the retrieval role when a profile is created, so a
    role with s3:GetObjectVersion but no s3:GetObject is refused; once granted, the same request works.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-S3-source.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ac = ctx.client("appconfig")

    bucket = ctx.unique_name("sim2real-xsvc-acgeto-").lower()
    region_args = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **region_args)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=_CONTENT).get("VersionId")
    _shaped(version, _S3_VERSION_ID, "the version id the versioned bucket minted")

    roles = {}
    for label in ("full", "partial"):
        name = ctx.unique_name(f"sim2real-xsvc-acgeto{label[0]}-")
        arn = iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]}),
            Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda name=name: _clear_role(iam, name), "NoSuchEntity"))
        _shaped(arn, rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", "the role ARN")
        roles[label] = (name, arn)
    partition = roles["full"][1].split(":")[1]
    object_arn = f"arn:{partition}:s3:::{bucket}/{_OBJECT}"
    for name, _ in roles.values():
        _allow(iam, name, "locate", ["s3:GetBucketLocation"], f"arn:{partition}:s3:::{bucket}")
    _allow(iam, roles["full"][0], "read", ["s3:GetObject", "s3:GetObjectVersion"], object_arn)
    _allow(iam, roles["partial"][0], "read", ["s3:GetObjectVersion"], object_arn)

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acgetoa-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    _shaped(app_id, _APPCONFIG_ID, "the application Id")
    shape = dict(ApplicationId=app_id, LocationUri=f"s3://{bucket}/{_OBJECT}", Type="AWS.Freeform",
                 Tags=_LABEL)

    def _forget(pid: str) -> None:
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=pid, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException",
        ))

    control = _try_profile(ac, roles["full"][1], Name="through-full", **shape)
    assert isinstance(control, str), f"the role with GetObject and GetObjectVersion was refused: {control!r}"
    _forget(control)

    refused = _try_profile(ac, roles["partial"][1], Name="through-partial", **shape)
    if isinstance(refused, str):
        _forget(refused)
    assert isinstance(refused, tuple), f"the role without GetObject was accepted: {refused!r}"
    assert refused == ("BadRequestException", _HEAD_DENIED.format(*_sent_ids(refused[1]))), (
        f"the role without GetObject gave {refused!r}"
    )
    listed = _names(ac, app_id)
    assert listed == ["through-full"], f"profiles listed after the refusal: {listed!r}"

    _allow(iam, roles["partial"][0], "read", ["s3:GetObject", "s3:GetObjectVersion"], object_arn)
    granted = _try_profile(
        ac, roles["partial"][1],
        settling=lambda got: got == ("BadRequestException", _HEAD_DENIED.format(*_sent_ids(got[1]))),
        Name="through-partial", **shape,
    )
    assert isinstance(granted, str), f"the same request after granting GetObject gave {granted!r}"
    _forget(granted)
    listed = _names(ac, app_id)
    assert listed == ["through-full", "through-partial"], f"profiles listed after the grant: {listed!r}"

    env_id = ac.create_environment(ApplicationId=app_id, Name="edge", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException",
    ))
    _shaped(env_id, _APPCONFIG_ID, "the environment Id")
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acgetos-"), DeploymentDurationInMinutes=0,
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
    dep = _wait_over(ac, app_id, env_id, number)
    assert (dep["State"], dep["ConfigurationVersion"]) == ("COMPLETE", version), (
        f"deploying through the granted role ended {dep['State']!r} at {dep['ConfigurationVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
