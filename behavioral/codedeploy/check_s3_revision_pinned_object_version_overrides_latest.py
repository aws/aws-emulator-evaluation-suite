"""s3-revision-pinned-object-version-overrides-latest."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 's3-revision-pinned-object-version-overrides-latest'
GROUP = 's3-revision'
SERVICES = ['codedeploy']

_KEY = "release/appspec.json"
_ALIAS = "current"
_LABEL = {"Key": "sim2real", "Value": "codedeploy-s3-version"}
_FINISHED = {"Succeeded", "Failed", "Stopped"}
_FUNCTION_SRC = "def handler(event, context):\n    return 'ok'\n"


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes in ``gone_codes`` count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _wait_for(probe, describe: str, limit_s: float = 180.0, step_s: float = 2.0):
    """Return ``probe()``'s first truthy answer, raising once ``limit_s`` has passed."""
    stop_at = time.monotonic() + limit_s
    while True:
        answer = probe()
        if answer:
            return answer
        if time.monotonic() > stop_at:
            raise AssertionError(f"{describe} did not happen within {limit_s}s")
        time.sleep(step_s)


def _role(ctx, iam, trusted: str, statements: list) -> str:
    """A role ``trusted`` may assume, holding one inline policy made of ``statements``."""
    name = ctx.unique_name("sim2real-cds3v-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": trusted}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grants"), "NoSuchEntity"))
    return arn


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _FUNCTION_SRC)
    return buf.getvalue()


def _settled(lam, name: str) -> bool:
    cfg = lam.get_function_configuration(FunctionName=name)
    assert cfg.get("State") != "Failed" and cfg.get("LastUpdateStatus") != "Failed", (
        f"function setup failed: {cfg.get('StateReason')!r} {cfg.get('LastUpdateStatusReason')!r}")
    return cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") == "Successful"


def _function(ctx, lam, role_arn: str) -> str:
    """A function the deployments shift an alias of; it is never invoked."""
    name = ctx.unique_name("sim2real-cds3v-fn-")[:64]
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _package()},
                                Environment={"Variables": {"RELEASE": "1"}},
                                Tags={_LABEL["Key"]: _LABEL["Value"]})
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: _settled(lam, name), f"function {name} to become active")
    return name


def _publish(lam, name: str, release: int) -> str:
    """Publish a version whose configuration differs from the one before it."""
    lam.update_function_configuration(FunctionName=name,
                                      Environment={"Variables": {"RELEASE": str(release)}})
    _wait_for(lambda: _settled(lam, name), f"function {name} to apply release {release}")
    return lam.publish_version(FunctionName=name)["Version"]


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cds3v-").lower()[:63]
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _appspec(function: str, source: str, target: str) -> bytes:
    doc = {"version": 0.0, "Resources": [{"shifted": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": function, "Alias": _ALIAS,
                       "CurrentVersion": source, "TargetVersion": target}}}]}
    return json.dumps(doc).encode()


def _finish(cd, deployment_id: str) -> dict:
    """The deployment once its status is terminal."""
    def read():
        info = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
        return info if info["status"] in _FINISHED else None

    return _wait_for(read, f"deployment {deployment_id} to finish", limit_s=240.0)


def _stop_if_running(cd, deployment_id: str) -> None:
    status = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]
    if status not in _FINISHED:
        cd.stop_deployment(deploymentId=deployment_id)
    _finish(cd, deployment_id)


def _deploy(ctx, cd, app: str, group: str, location: dict) -> dict:
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "S3", "s3Location": location})["deploymentId"]
    ctx.on_cleanup(lambda d=deployment_id: _stop_if_running(cd, d))
    return _finish(cd, deployment_id)


def _alias_at(lam, function: str, version: str) -> dict:
    def read():
        alias = lam.get_alias(FunctionName=function, Name=_ALIAS)
        return alias if alias["FunctionVersion"] == version else None

    return _wait_for(read, f"alias {_ALIAS} to point at version {version}", limit_s=60.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A deployment whose S3 revision names an older object version deploys that version's AppSpec
    rather than the key's latest one, and leaving the version out deploys the latest.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_S3Location.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    cd = ctx.client("codedeploy")

    bucket = _versioned_bucket(ctx, s3)
    function_role = _role(ctx, iam, "lambda.amazonaws.com", [])
    function = _function(ctx, lam, function_role)
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{function}"
    deployer_role = _role(ctx, iam, "codedeploy.amazonaws.com", [
        {"Effect": "Allow", "Action": ["lambda:GetAlias", "lambda:UpdateAlias",
                                       "lambda:GetProvisionedConcurrencyConfig"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}])

    first = lam.publish_version(FunctionName=function)["Version"]
    second = _publish(lam, function, 2)
    third = _publish(lam, function, 3)
    assert len({first, second, third}) == 3, f"published versions collided: {first, second, third!r}"
    lam.create_alias(FunctionName=function, Name=_ALIAS, FunctionVersion=first)

    older = s3.put_object(Bucket=bucket, Key=_KEY, Body=_appspec(function, first, second))
    newer = s3.put_object(Bucket=bucket, Key=_KEY, Body=_appspec(function, second, third))
    old_version, new_version = older["VersionId"], newer["VersionId"]
    assert old_version != new_version, f"both uploads returned object version {old_version!r}"

    app = ctx.unique_name("sim2real-cds3v-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_LABEL])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-cds3v-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deployer_role,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"})
            break
        except ClientError as exc:
            # CodeDeploy refuses a service role it cannot assume yet.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))

    for attempt in range(6):
        pinned = _deploy(ctx, cd, app, group, {"bucket": bucket, "key": _KEY,
                                               "bundleType": "JSON", "version": old_version})
        # The deployment can run before the new service role is visible to it.
        missing = (pinned.get("errorInformation") or {}).get("code") == "IAM_ROLE_MISSING"
        if not missing or attempt == 5:
            break
        time.sleep(min(2 ** attempt, 10))
    assert pinned["status"] == "Succeeded", (
        f"the deployment pinned to the older object version ended {pinned['status']!r}: "
        f"{pinned.get('errorInformation')!r}")
    sent = pinned["revision"]["s3Location"]
    assert sent.get("version") == old_version and sent.get("key") == _KEY, (
        f"the deployment records an S3 location of key {sent.get('key')!r} and a version "
        f"{'equal to' if sent.get('version') == new_version else 'other than'} the latest")
    alias = _alias_at(lam, function, second)
    assert not (alias.get("RoutingConfig") or {}).get("AdditionalVersionWeights"), (
        f"the finished deployment left weighted routing: {alias.get('RoutingConfig')!r}")

    latest = _deploy(ctx, cd, app, group, {"bucket": bucket, "key": _KEY, "bundleType": "JSON"})
    assert latest["status"] == "Succeeded", (
        f"the deployment of the key's latest object ended {latest['status']!r}: "
        f"{latest.get('errorInformation')!r}")
    _alias_at(lam, function, third)

    revisions = cd.get_application_revision(
        applicationName=app,
        revision={"revisionType": "S3", "s3Location": {
            "bucket": bucket, "key": _KEY, "bundleType": "JSON", "version": old_version}})
    registered = revisions["revision"]["s3Location"]
    assert registered.get("version") == old_version, (
        f"the pinned revision reads back with version "
        f"{'latest' if registered.get('version') == new_version else repr(registered.get('version'))}")
    superseded = revisions["revisionInfo"]["deploymentGroups"]
    assert superseded == [], (
        f"after a later deployment the pinned revision is still the target of {superseded!r}")
    current = cd.get_application_revision(applicationName=app, revision=latest["revision"])
    targets = current["revisionInfo"]["deploymentGroups"]
    assert targets == [group], f"the latest revision is the target of {targets!r}, not the group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
