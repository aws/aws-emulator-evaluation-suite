"""on-premises-tag-set-type-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'on-premises-tag-set-type-outside-enum-rejected'
GROUP = 'deployment-groups'
SERVICES = ['codedeploy']

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_LOOKUP = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["ec2:DescribeInstances", "tag:GetResources"],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on everything but the resource's not-found codes."""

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
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_group_once_role_is_usable(cd, **kwargs) -> str:
    """CreateDeploymentGroup, retried only while the new role is not yet assumable by CodeDeploy."""
    delay = 2.0
    attempt = 0
    while True:
        try:
            return cd.create_deployment_group(**kwargs)["deploymentGroupId"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt >= 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeploymentGroup stores an on-premises tag set of KEY_ONLY and VALUE_ONLY filters, and
    refuses the same set with one filter Type of VALUE (InvalidTagException, sent with no message),
    creating no group for the refused call.
    """
    iam = ctx.client("iam")
    cd = ctx.client("codedeploy")
    role = ctx.unique_name("sim2real-behav-cdopts-r-")
    app = ctx.unique_name("sim2real-behav-cdopts-")
    kept = ctx.unique_name("sim2real-behav-cdopts-ok-")
    refused = ctx.unique_name("sim2real-behav-cdopts-no-")
    rack_value = ctx.unique_name("sim2real-rack-")

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real CodeDeploy role for an on-premises tag set",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="instance-lookup", PolicyDocument=json.dumps(_LOOKUP))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="instance-lookup"), "NoSuchEntity"
    ))

    cd.create_application(
        applicationName=app, computePlatform="Server", tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"
    ))

    legal = [[{"Key": "rack", "Type": "KEY_ONLY"}], [{"Value": rack_value, "Type": "VALUE_ONLY"}]]
    group_id = _create_group_once_role_is_usable(
        cd, applicationName=app, deploymentGroupName=kept, serviceRoleArn=role_arn,
        onPremisesTagSet={"onPremisesTagSetList": legal},
    )
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=kept),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))
    stored = cd.get_deployment_group(applicationName=app, deploymentGroupName=kept)["deploymentGroupInfo"]
    assert stored["deploymentGroupId"] == group_id, (
        f"the group read back has id {stored['deploymentGroupId']!r}, not the created {group_id!r}"
    )
    assert stored["onPremisesTagSet"]["onPremisesTagSetList"] == legal, (
        f"stored on-premises tag set is {stored['onPremisesTagSet']!r}, expected {legal!r}"
    )

    broken = [[{"Key": "rack", "Type": "KEY_ONLY"}], [{"Value": rack_value, "Type": "VALUE"}]]
    # Registered first: a target that wrongly accepts the set still has the group removed.
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=refused),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))
    code, message = _refusal(lambda: cd.create_deployment_group(
        applicationName=app, deploymentGroupName=refused, serviceRoleArn=role_arn,
        onPremisesTagSet={"onPremisesTagSetList": broken},
    ))
    assert code == "InvalidTagException", f"a tag set filter Type of VALUE was refused with {code!r}"
    assert message == "", f"the refusal carried the message {message!r}, expected none"

    absent_code, absent_message = _refusal(
        lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=refused)
    )
    assert absent_code == "DeploymentGroupDoesNotExistException", (
        f"reading the refused group gave {absent_code!r}"
    )
    assert absent_message == f"No Deployment Group found for name: {refused}", (
        f"reading the refused group gave the message {absent_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
