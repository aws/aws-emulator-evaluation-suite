"""list-deployments-group-of-another-or-deleted-application-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-group-of-another-or-deleted-application-rejected"
GROUP = "existence"
SERVICES = ["codedeploy"]

_MARK = [{"Key": "sim2real", "Value": "list-deployments-owner"}]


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises with what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, but it answered {answer!r}")


def _codedeploy_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cdowner-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "codedeploy.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_MARK
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ec2:DescribeInstances", "tag:GetResources"],
                "Resource": "*",
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="reads", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="reads"), "NoSuchEntity")
    )
    return arn


def _app(ctx, cd, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    cd.create_application(applicationName=name, computePlatform="Server", tags=_MARK)
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_application(applicationName=name),
            "ApplicationDoesNotExistException",
        )
    )
    return name


def _ids(cd, app: str, group: str) -> list:
    pages = cd.get_paginator("list_deployments").paginate(
        applicationName=app, deploymentGroupName=group
    )
    return [d for page in pages for d in page["deployments"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDeployments resolves a group within the named application: a group name owned by another
    application, or one since deleted, is refused with DeploymentGroupDoesNotExistException.
    """
    cd = ctx.client("codedeploy")
    role_arn = _codedeploy_role(ctx, ctx.client("iam"))
    owner = _app(ctx, cd, "sim2real-cdowner-app-")
    stranger = _app(ctx, cd, "sim2real-cdstranger-app-")

    group = ctx.unique_name("sim2real-cdowner-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=owner,
                deploymentGroupName=group,
                serviceRoleArn=role_arn,
                ec2TagFilters=[{"Key": "sim2real-none", "Value": group, "Type": "KEY_AND_VALUE"}],
            )
            break
        except ClientError as exc:
            # CodeDeploy refuses a fresh role until it can assume it.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: cd.delete_deployment_group(applicationName=owner, deploymentGroupName=group),
            "ApplicationDoesNotExistException",
        )
    )

    listed = _ids(cd, owner, group)
    assert listed == [], f"a group with no deployments listed {len(listed)} id(s)"

    expected = ("DeploymentGroupDoesNotExistException", f"No Deployment Group found for name: {group}")
    foreign = _refused(lambda: cd.list_deployments(applicationName=stranger, deploymentGroupName=group))
    assert foreign == expected, (
        f"naming the group under an application that does not own it answered {foreign!r}, "
        f"expected {expected!r}"
    )
    stranger_groups = cd.list_deployment_groups(applicationName=stranger)["deploymentGroups"]
    assert stranger_groups == [], (
        f"the refused listing left the other application with groups {stranger_groups!r}"
    )

    deleted = cd.delete_deployment_group(applicationName=owner, deploymentGroupName=group)
    assert deleted.get("hooksNotCleanedUp") == [], (
        f"deleting an EC2 tag group reported hooks left behind: {deleted.get('hooksNotCleanedUp')!r}"
    )
    gone = _refused(lambda: cd.list_deployments(applicationName=owner, deploymentGroupName=group))
    assert gone == expected, (
        f"listing the deleted group answered {gone!r}, expected {expected!r}"
    )
    still = cd.get_application(applicationName=owner)["application"]["applicationName"]
    assert still == owner, f"the owning application read back as {still!r} after its group was deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
