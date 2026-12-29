"""secure-string-under-customer-key-deployed-without-a-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secure-string-under-customer-key-deployed-without-a-key-rejected"
GROUP = "deployment-encryption"
SERVICES = ["appconfig", "ssm"]

_SETTLED = {"COMPLETE", "ROLLED_BACK", "REVERTED"}
_ID = r"[a-z0-9]{4,7}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern: str, what: str):
    """Return ``value`` once it matches ``pattern`` in full, the form AWS documents for it."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} {value!r} is not {pattern}"
    return value


def _number(value, what: str) -> int:
    """Return a DeploymentNumber once it is a positive integer."""
    assert isinstance(value, int) and not isinstance(value, bool) and value >= 1, (
        f"{what} DeploymentNumber {value!r} is not an integer >= 1")
    return value


def _quietly_gone(call, *absent: str):
    """Cleanup that runs ``call``; only the resource's ``absent`` codes count as already deleted."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return cleanup


def _rejection(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` gets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartDeployment was accepted, expected a refusal: {answer!r}")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a repeat passes only once the key reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if exc.response["Error"]["Code"] != "KMSInvalidStateException" or state != "PendingDeletion":
            raise


def _drop_role(iam, role: str) -> None:
    """Delete the role's inline policies, then the role."""
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _app_gone(ac, app_id: str) -> None:
    """Wait until the application reads as not found, so the key outlives what it sealed."""
    deadline = time.monotonic() + 90.0
    while True:
        try:
            ac.get_application(ApplicationId=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the application was still readable 90 s after its delete")
        time.sleep(2.0)


def _profile(ac, app_id: str, name: str, uri: str, role_arn: str, labels: dict) -> str:
    """Create an SSM-backed profile, retrying while the new retrieval role cannot yet be assumed."""
    pause = 2.0
    for attempt in range(10):
        try:
            return ac.create_configuration_profile(
                ApplicationId=app_id, Name=name, LocationUri=uri, RetrievalRoleArn=role_arn,
                Tags=labels)["Id"]
        except ClientError as exc:
            err = exc.response["Error"]
            # A role minutes old is refused as unassumable until IAM propagates it.
            if err["Code"] != "BadRequestException" or "assume role" not in err["Message"] or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _settle(ctx, ac, app_id: str, env_id: str, number: int) -> dict:
    """Read one deployment until it reaches a terminal state, within the check's remaining time."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        dep = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        if dep["State"] in _SETTLED:
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {dep['State']!r} after {cap:.0f}s")
        time.sleep(2.0)


def _deployments(ac, app_id: str, env_id: str) -> dict:
    pages = ac.get_paginator("list_deployments").paginate(ApplicationId=app_id, EnvironmentId=env_id)
    return {d["DeploymentNumber"]: d["State"] for page in pages for d in page["Items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment of a SecureString parameter sealed with a customer managed key is refused
    without KmsKeyIdentifier and completes naming it; one under the AWS managed key needs none.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-deploying.html
    """
    ac = ctx.client("appconfig")
    ssm = ctx.client("ssm")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    stem = ctx.unique_name("sim2real-xsvc-acss-")
    labels = {"sim2real": CHECK}

    key = kms.create_key(Description=f"{stem} parameter key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    key_id = _shaped(key["KeyId"], _UUID, "KeyId")
    key_arn = _shaped(
        key["Arn"], rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", "key Arn")

    sealed, managed = f"{stem}-cmk", f"{stem}-aws"
    sealed_version = ssm.put_parameter(
        Name=sealed, Value='{"mode":"sealed"}', Type="SecureString", KeyId=key_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Version"]
    ctx.on_cleanup(_quietly_gone(lambda: ssm.delete_parameter(Name=sealed), "ParameterNotFound"))
    managed_version = ssm.put_parameter(
        Name=managed, Value='{"mode":"managed"}', Type="SecureString",
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Version"]
    ctx.on_cleanup(_quietly_gone(lambda: ssm.delete_parameter(Name=managed), "ParameterNotFound"))
    # DescribeParameters can trail PutParameter: read until the parameter is listed.
    deadline = time.monotonic() + 60.0
    stored = []
    while not stored and time.monotonic() < deadline:
        stored = ssm.describe_parameters(
            ParameterFilters=[{"Key": "Name", "Values": [sealed]}])["Parameters"]
        if not stored:
            time.sleep(2.0)
    assert [(p["Type"], p.get("KeyId")) for p in stored] == [("SecureString", key_arn)], (
        f"the sealed parameter is described as {stored!r}")

    role = f"{stem}-rr"
    iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    params = [f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{n}" for n in (sealed, managed)]
    iam.put_role_policy(RoleName=role, PolicyName="read-parameters", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": params},
            {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arn}]}))
    role_arn = _shaped(iam.get_role(RoleName=role)["Role"]["Arn"],
                       rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", "role Arn")

    app_id = ac.create_application(Name=stem, Tags=labels)["Id"]
    ctx.on_cleanup(lambda a=app_id: _app_gone(ac, a))
    ctx.on_cleanup(_quietly_gone(lambda a=app_id: ac.delete_application(ApplicationId=a),
                                 "ResourceNotFoundException"))
    _shaped(app_id, _ID, "application Id")
    envs = {}
    for label in ("sealed", "managed"):
        env_id = ac.create_environment(ApplicationId=app_id, Name=f"{stem}-{label}", Tags=labels)["Id"]
        ctx.on_cleanup(_quietly_gone(
            lambda e=env_id: ac.delete_environment(
                ApplicationId=app_id, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        envs[label] = _shaped(env_id, _ID, f"{label} environment Id")
    profiles = {}
    for label, name in (("sealed", sealed), ("managed", managed)):
        cp_id = _profile(ac, app_id, f"{stem}-{label}-cp", f"ssm-parameter://{name}", role_arn, labels)
        ctx.on_cleanup(_quietly_gone(
            lambda p=cp_id: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        profiles[label] = _shaped(cp_id, _ID, f"{label} configuration profile Id")

    strategy = ac.create_deployment_strategy(
        Name=f"{stem}-now", DeploymentDurationInMinutes=0, GrowthFactor=100.0,
        FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=labels)["Id"]
    ctx.on_cleanup(_quietly_gone(lambda s=strategy: ac.delete_deployment_strategy(DeploymentStrategyId=s),
                                 "ResourceNotFoundException"))
    _shaped(strategy, _ID, "deployment strategy Id")

    def request(label: str, version: int) -> dict:
        return {"ApplicationId": app_id, "EnvironmentId": envs[label], "DeploymentStrategyId": strategy,
                "ConfigurationProfileId": profiles[label], "ConfigurationVersion": str(version)}

    got = _rejection(lambda: ac.start_deployment(**request("sealed", sealed_version)))
    assert got == (
        "BadRequestException",
        "KmsKeyIdentifier required when deploying a SecureString with a customer managed key (CMK)",
    ), f"the sealed parameter with no key answered {got!r}"
    left_behind = _deployments(ac, app_id, envs["sealed"])
    assert left_behind == {}, f"the refused StartDeployment left deployments {left_behind!r}"

    number = _number(ac.start_deployment(KmsKeyIdentifier=key_arn, **request("sealed", sealed_version))[
        "DeploymentNumber"], "the sealed deployment's")
    dep = _settle(ctx, ac, app_id, envs["sealed"], number)
    assert (dep["State"], dep.get("KmsKeyArn"), dep["ConfigurationVersion"]) == (
        "COMPLETE", key_arn, str(sealed_version)), (
        f"the deployment naming the key reads state {dep['State']!r}, key {dep.get('KmsKeyArn')!r}, "
        f"version {dep['ConfigurationVersion']!r}")
    deadline = time.monotonic() + 60.0
    listed = _deployments(ac, app_id, envs["sealed"])
    while listed.get(number) != "COMPLETE" and time.monotonic() < deadline:
        time.sleep(2.0)
        listed = _deployments(ac, app_id, envs["sealed"])
    assert listed == {number: "COMPLETE"}, f"the sealed environment lists deployments {listed!r}"

    twin = _number(ac.start_deployment(**request("managed", managed_version))["DeploymentNumber"],
                   "the managed deployment's")
    plain = _settle(ctx, ac, app_id, envs["managed"], twin)
    assert (plain["State"], plain.get("KmsKeyArn")) == ("COMPLETE", None), (
        f"the AWS managed key parameter deployed with no key reads state {plain['State']!r}, "
        f"key {plain.get('KmsKeyArn')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
