"""create-deployment-group-fourth-ec2-tag-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-group-fourth-ec2-tag-group-rejected"
GROUP = "deployment-group-targets"
SERVICES = ["codedeploy", "iam"]

_LIMIT_MESSAGE = (
    "The number of lists included in the tag set exceeded the maximum allowed limit of 3. "
    "Remove the excess lists from the request, and then try again."
)


def _tag_groups(count: int) -> list[list[dict]]:
    """``count`` tag groups, each matching one value of its own key."""
    return [[{"Key": f"tier{i}", "Value": f"band{i}", "Type": "KEY_AND_VALUE"}]
            for i in range(count)]


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an answer instead raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _service_role(ctx, iam) -> str:
    """A role CodeDeploy assumes, allowed only to read the instances a tag set selects."""
    name = ctx.unique_name("sim2real-cdtg-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["ec2:DescribeInstances", "tag:GetResources"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read"), "NoSuchEntity"))
    return arn


def _retry_role(fn):
    """Call ``fn``, retrying a bounded number of times while a new role has not propagated."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeploymentGroup accepts an ec2TagSet of three tag groups and refuses four with
    TagSetListLimitExceededException, creating no group for the refused request.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/instances-tagging.html
    """
    cd = ctx.client("codedeploy")
    iam = ctx.client("iam")
    role = _service_role(ctx, iam)

    app = ctx.unique_name("sim2real-cdtg-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))

    kept = ctx.unique_name("sim2real-cdtg-three-")
    _retry_role(lambda: cd.create_deployment_group(
        applicationName=app, deploymentGroupName=kept, serviceRoleArn=role,
        ec2TagSet={"ec2TagSetList": _tag_groups(3)}))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=kept),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))

    refused_name = ctx.unique_name("sim2real-cdtg-four-")
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=refused_name),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))
    refused = _refused(lambda: cd.create_deployment_group(
        applicationName=app, deploymentGroupName=refused_name, serviceRoleArn=role,
        ec2TagSet={"ec2TagSetList": _tag_groups(4)}))
    assert refused == ("TagSetListLimitExceededException", _LIMIT_MESSAGE), (
        f"a four-group ec2TagSet answered {refused!r}"
    )

    absent = _refused(lambda: cd.get_deployment_group(
        applicationName=app, deploymentGroupName=refused_name))
    assert absent == ("DeploymentGroupDoesNotExistException",
                      f"No Deployment Group found for name: {refused_name}"), (
        f"reading the refused group answered {absent!r}"
    )

    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=kept)["deploymentGroupInfo"]
    stored = info.get("ec2TagSet", {}).get("ec2TagSetList")
    assert stored == _tag_groups(3), f"the three-group set read back as {stored!r}"
    pages = cd.get_paginator("list_deployment_groups").paginate(applicationName=app)
    listed = sorted(g for page in pages for g in page["deploymentGroups"])
    assert listed == [kept], f"the application lists groups {listed!r}, expected only {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
