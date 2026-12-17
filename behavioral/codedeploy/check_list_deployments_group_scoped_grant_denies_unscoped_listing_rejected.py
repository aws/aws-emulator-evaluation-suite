"""list-deployments-group-scoped-grant-denies-unscoped-listing-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-group-scoped-grant-denies-unscoped-listing-rejected"
GROUP = "auth"
SERVICES = ["codedeploy"]

_SESSION = "group-scoped-lister"
_TERMINAL = ("Succeeded", "Failed", "Stopped")
_TAG = [{"Key": "sim2real", "Value": "list-deployments-scope"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _denial_text(region: str, principal: str, resource: str, auth_id: str) -> str:
    """The exact denial IAM writes for this principal and resource, keyed by its authorization id."""
    return (
        f"User: {principal} is not authorized to perform: codedeploy:ListDeployments on "
        f"resource: {resource} because no identity-based policy allows the "
        f"codedeploy:ListDeployments action. Go to https://{region}.console.aws.amazon.com/iam/"
        f"home?region={region}#/authorization-details/{auth_id} for complete details, or call "
        f"the GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
    )


def _auth_id(message: str) -> str:
    """The per-request authorization id a denial ends with; it differs on every request."""
    auth_id = message.rsplit(" ", 1)[-1]
    assert auth_id.isalnum(), f"the denial does not end with an authorization id: {message!r}"
    return auth_id


def _role(ctx, iam, prefix: str, trust_principal: dict, statements: list) -> tuple[str, str]:
    """A role trusting ``trust_principal`` with one inline policy; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
        )
    )
    return name, arn


def _revision_bucket(ctx, s3) -> dict:
    """A bucket of this check's own holding a zipped AppSpec; returns the S3 revision."""
    bucket = ctx.unique_name("sim2real-cdscope-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    key = "bundle.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=payload.getvalue())
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket", "NoSuchKey")
    )
    return {
        "revisionType": "S3",
        "s3Location": {"bucket": bucket, "key": key, "bundleType": "zip"},
    }


def _group(ctx, cd, app: str, role_arn: str) -> str:
    """A Server deployment group whose tag filter matches no instance."""
    name = ctx.unique_name("sim2real-cdscope-dg-")
    filters = [{"Key": "sim2real-match", "Value": name, "Type": "KEY_AND_VALUE"}]
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app,
                deploymentGroupName=name,
                serviceRoleArn=role_arn,
                ec2TagFilters=filters,
            )
            break
        except ClientError as exc:
            # A fresh service role is refused until IAM lets CodeDeploy assume it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
            "ApplicationDoesNotExistException",
        )
    )
    return name


def _assume(sts, role_arn: str) -> dict:
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            # A new role's trust policy can take a few seconds to admit the caller.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


def _scoped_ids(lister, app: str, group: str) -> list:
    for attempt in range(10):
        try:
            pages = lister.get_paginator("list_deployments").paginate(
                applicationName=app, deploymentGroupName=group
            )
            return [d for page in pages for d in page["deployments"]]
        except ClientError as exc:
            # The inline grant becomes effective for the new session only after propagation.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


def _all_ids(cd) -> list:
    pages = cd.get_paginator("list_deployments").paginate()
    return [d for page in pages for d in page["deployments"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListDeployments grant on one deployment group admits listing that group only: listing every
    deployment, or a sibling group, is refused with AccessDeniedException for the same principal.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/auth-and-access-control-permissions-reference.html
    """
    cd = ctx.client("codedeploy")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    s3 = ctx.client("s3")
    account = ctx.account
    region = ctx.region

    _, service_role = _role(
        ctx,
        iam,
        "sim2real-cdscope-svc-",
        {"Service": "codedeploy.amazonaws.com"},
        [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "tag:GetResources",
                    "autoscaling:DescribeAutoScalingGroups",
                ],
                "Resource": "*",
            }
        ],
    )
    revision = _revision_bucket(ctx, s3)

    app = ctx.unique_name("sim2real-cdscope-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_application(applicationName=app),
            "ApplicationDoesNotExistException",
        )
    )
    granted = _group(ctx, cd, app, service_role)
    sibling = _group(ctx, cd, app, service_role)

    deployment = cd.create_deployment(
        applicationName=app, deploymentGroupName=granted, revision=revision
    )["deploymentId"]
    assert re.fullmatch(r"d-[A-Z0-9]{9}", deployment), (
        f"CreateDeployment returned a deployment id of unexpected shape: {deployment!r}"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left / 3)))
    status = cd.get_deployment(deploymentId=deployment)["deploymentInfo"]["status"]
    while status not in _TERMINAL and time.monotonic() < deadline:
        time.sleep(2.0)
        status = cd.get_deployment(deploymentId=deployment)["deploymentInfo"]["status"]
    assert status in _TERMINAL, f"the deployment never finished; last status {status!r}"

    # The partition comes from an ARN the target itself returned.
    partition = service_role.split(":")[1]
    granted_arn = f"arn:{partition}:codedeploy:{region}:{account}:deploymentgroup:{app}/{granted}"
    lister_name, lister_arn = _role(
        ctx,
        iam,
        "sim2real-cdscope-lister-",
        {"AWS": f"arn:{partition}:iam::{account}:root"},
        [{"Effect": "Allow", "Action": "codedeploy:ListDeployments", "Resource": granted_arn}],
    )
    creds = _assume(sts, lister_arn)
    lister = ctx.client(
        "codedeploy",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    scoped = _scoped_ids(lister, app, granted)
    assert scoped == [deployment], (
        f"listing the granted group returned {len(scoped)} id(s); expected exactly its one deployment"
    )

    session_arn = f"arn:{partition}:sts::{account}:assumed-role/{lister_name}/{_SESSION}"
    unscoped = _refusal(lambda: lister.list_deployments())
    every_group = f"arn:{partition}:codedeploy:{region}:{account}:deploymentgroup:*"
    expected_unscoped = (
        "AccessDeniedException",
        _denial_text(region, session_arn, every_group, _auth_id(unscoped[1])),
    )
    assert unscoped == expected_unscoped, (
        f"an unscoped ListDeployments under a group-scoped grant answered {unscoped!r}, "
        f"expected {expected_unscoped!r}"
    )

    sibling_arn = f"arn:{partition}:codedeploy:{region}:{account}:deploymentgroup:{app}/{sibling}"
    other = _refusal(
        lambda: lister.list_deployments(applicationName=app, deploymentGroupName=sibling)
    )
    expected_other = (
        "AccessDeniedException",
        _denial_text(region, session_arn, sibling_arn, _auth_id(other[1])),
    )
    assert other == expected_other, (
        f"listing an ungranted sibling group answered {other!r}, expected {expected_other!r}"
    )

    # The refusals leave the grant intact, and the unscoped listing works for a principal granted it.
    again = _scoped_ids(lister, app, granted)
    assert again == [deployment], (
        f"after the refusals the granted group listed {len(again)} id(s), expected its one deployment"
    )
    everything = _all_ids(cd)
    assert deployment in everything, (
        f"the unscoped listing by the creating principal omitted the deployment "
        f"({len(everything)} id(s) listed)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
