"""delete-resources-by-external-id-spares-unlinked-application."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-resources-by-external-id-spares-unlinked-application'
GROUP = 'lifecycle'
SERVICES = ['codedeploy']

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

# The reads CodeDeploy makes to resolve an EC2 tag-filter group; nothing is deployed.
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "tag:GetResources"],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="tag-group-reads")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _create_group(cd, ctx, app: str, group: str, role_arn: str, tag_value: str) -> str:
    """Create the deployment group, retrying while the new role propagates to CodeDeploy."""
    delay = 2.0
    for attempt in range(10):
        try:
            return cd.create_deployment_group(
                applicationName=app,
                deploymentGroupName=group,
                serviceRoleArn=role_arn,
                ec2TagFilters=[{"Key": "sim2real-group", "Value": tag_value, "Type": "KEY_AND_VALUE"}],
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["deploymentGroupId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            if ctx.time_left() < 60:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("deployment group was not created")


def _app_names(cd) -> set[str]:
    names: set[str] = set()
    for page in cd.get_paginator("list_applications").paginate():
        names.update(page["applications"])
    return names


def _group_names(cd, app: str) -> set[str]:
    names: set[str] = set()
    for page in cd.get_paginator("list_deployment_groups").paginate(applicationName=app):
        names.update(page["deploymentGroups"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteResourcesByExternalId answers 200 with no output members for ids nothing is linked to,
    leaving an application and deployment group made through the API readable; deleted afterwards,
    each is refused as not found by Get and Update. Deleting linked resources is not asserted here.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeleteResourcesByExternalId.html
    """
    cd = ctx.client("codedeploy")
    iam = ctx.client("iam")
    app = ctx.unique_name("sim2real-behav-cdext-app-")
    group = ctx.unique_name("sim2real-behav-cdext-dg-")
    role = ctx.unique_name("sim2real-behav-cdext-role-")
    tag_value = ctx.unique_name("sim2real-cdext-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"role ARN has an unexpected form: {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="tag-group-reads",
                        PolicyDocument=json.dumps(_ROLE_POLICY))

    app_id = cd.create_application(
        applicationName=app, computePlatform="Server",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["applicationId"]
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    assert _UUID.match(app_id), f"applicationId is not a UUID: {app_id!r}"

    group_id = _create_group(cd, ctx, app, group, role_arn, tag_value)
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))
    assert _UUID.match(group_id), f"deploymentGroupId is not a UUID: {group_id!r}"

    stack_id = (f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/"
                f"{ctx.unique_name('sim2real-cdext-stack-')}/{uuid.uuid4()}")
    for external_id in (stack_id, app_id, group_id, role_arn, tag_value, app, group):
        resp = cd.delete_resources_by_external_id(externalId=external_id)
        status = resp["ResponseMetadata"]["HTTPStatusCode"]
        members = sorted(k for k in resp if k != "ResponseMetadata")
        assert status == 200, f"DeleteResourcesByExternalId answered HTTP {status}, expected 200"
        assert members == [], f"DeleteResourcesByExternalId returned output members {members!r}"

    info = cd.get_application(applicationName=app)["application"]
    assert info["applicationId"] == app_id, "the application read back under a different id"
    assert info["applicationName"] == app, f"application name read back as {info['applicationName']!r}"
    assert info["computePlatform"] == "Server", (
        f"computePlatform read back as {info.get('computePlatform')!r}, expected 'Server'"
    )
    dg = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)["deploymentGroupInfo"]
    assert dg["deploymentGroupId"] == group_id, "the deployment group read back under a different id"
    assert dg["serviceRoleArn"] == role_arn, "the deployment group's service role changed"
    filters = [(f["Key"], f["Value"], f["Type"]) for f in dg["ec2TagFilters"]]
    assert filters == [("sim2real-group", tag_value, "KEY_AND_VALUE")], (
        f"ec2TagFilters read back as {len(filters)} filter(s) with types {[f[2] for f in filters]!r}"
    )
    assert app in _app_names(cd), "ListApplications no longer lists the application"
    assert _group_names(cd, app) == {group}, (
        f"ListDeploymentGroups lists {len(_group_names(cd, app))} group(s), expected the one created"
    )

    cd.delete_deployment_group(applicationName=app, deploymentGroupName=group)
    code, message = _refusal(
        lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=group))
    got = (code, message.replace(group, "<name>"))
    assert got == ("DeploymentGroupDoesNotExistException",
                   "No Deployment Group found for name: <name>"), (
        f"reading the deleted deployment group gave {got!r}"
    )
    code, message = _refusal(lambda: cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=group, newDeploymentGroupName=group))
    got = (code, message.replace(group, "<name>"))
    assert got == ("DeploymentGroupDoesNotExistException",
                   "No Deployment Group found for name: <name>"), (
        f"updating the deleted deployment group gave {got!r}"
    )
    cd.delete_application(applicationName=app)
    code, message = _refusal(lambda: cd.get_application(applicationName=app))
    got = (code, message.replace(app, "<name>"))
    assert got == ("ApplicationDoesNotExistException", "No application found for name: <name>"), (
        f"reading the deleted application gave {got!r}"
    )
    code, message = _refusal(lambda: cd.update_application(applicationName=app, newApplicationName=app))
    got = (code, message.replace(app, "<name>"))
    assert got == ("ApplicationDoesNotExistException", "No application found for name: <name>"), (
        f"updating the deleted application gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
