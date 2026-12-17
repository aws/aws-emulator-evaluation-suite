"""outdated-instances-strategy-ignore-persists-until-updated."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "outdated-instances-strategy-ignore-persists-until-updated"
GROUP = "deployment-group-settings"
SERVICES = ["codedeploy"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment group keeps outdatedInstancesStrategy IGNORE across unrelated updates until an
    update sets UPDATE, and a group created without it defaults to UPDATE.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-groups-configure-advanced-options.html
    """
    cd = ctx.client("codedeploy")
    role_arn = _service_role(ctx)
    app = ctx.unique_name("sim2real-cdoutdated-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))

    ignoring = ctx.unique_name("sim2real-dg-ignore-")
    _create_group(ctx, cd, app, ignoring, role_arn, outdatedInstancesStrategy="IGNORE")
    defaulted = ctx.unique_name("sim2real-dg-default-")
    _create_group(ctx, cd, app, defaulted, role_arn)

    assert _strategy(cd, app, ignoring) == "IGNORE", (
        f"a group created with IGNORE reads back {_strategy(cd, app, ignoring)!r}"
    )
    assert _strategy(cd, app, defaulted) == "UPDATE", (
        f"a group created without the member must default to UPDATE, got "
        f"{_strategy(cd, app, defaulted)!r}"
    )

    # An update that omits the member leaves the stored strategy as it was.
    cd.update_deployment_group(
        applicationName=app,
        currentDeploymentGroupName=ignoring,
        deploymentConfigName="CodeDeployDefault.AllAtOnce",
    )
    info = _group(cd, app, ignoring)
    assert info["deploymentConfigName"] == "CodeDeployDefault.AllAtOnce", (
        f"the unrelated update did not apply: {info['deploymentConfigName']!r}"
    )
    assert info["outdatedInstancesStrategy"] == "IGNORE", (
        f"an update that omits outdatedInstancesStrategy must keep IGNORE, got "
        f"{info['outdatedInstancesStrategy']!r}"
    )

    cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=ignoring, outdatedInstancesStrategy="UPDATE"
    )
    batch = cd.batch_get_deployment_groups(
        applicationName=app, deploymentGroupNames=[ignoring, defaulted]
    )["deploymentGroupsInfo"]
    strategies = {g["deploymentGroupName"]: g["outdatedInstancesStrategy"] for g in batch}
    assert strategies == {ignoring: "UPDATE", defaulted: "UPDATE"}, (
        f"after setting UPDATE both groups must report UPDATE, got {strategies!r}"
    )
    assert _group(cd, app, ignoring)["deploymentConfigName"] == "CodeDeployDefault.AllAtOnce", (
        "setting the strategy must not reset the group's deployment configuration"
    )


def _create_group(ctx, cd, app, name, role_arn, **extra):
    """Create an on-premises in-place group, retrying while the new role propagates."""
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app,
                deploymentGroupName=name,
                serviceRoleArn=role_arn,
                onPremisesInstanceTagFilters=[
                    {"Key": "sim2real-group", "Value": name, "Type": "KEY_AND_VALUE"}
                ],
                tags=[{"Key": "sim2real", "Value": CHECK}],
                **extra,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))


def _group(cd, app, name) -> dict:
    return cd.get_deployment_group(applicationName=app, deploymentGroupName=name)[
        "deploymentGroupInfo"
    ]


def _strategy(cd, app, name):
    return _group(cd, app, name).get("outdatedInstancesStrategy")


def _service_role(ctx) -> str:
    """A role CodeDeploy can assume, with the reads an on-premises group's deployments make."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cdoutdated-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["tag:GetResources", "ec2:DescribeInstances",
                   "autoscaling:DescribeAutoScalingGroups"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="codedeploy-reads",
                        PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="codedeploy-reads"),
        "NoSuchEntity",
    ))
    return arn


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
