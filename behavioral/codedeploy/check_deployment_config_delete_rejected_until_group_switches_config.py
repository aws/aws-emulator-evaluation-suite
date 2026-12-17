"""deployment-config-delete-rejected-until-group-switches-config."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-config-delete-rejected-until-group-switches-config"
GROUP = "deployment-config-lifecycle"
SERVICES = ["codedeploy"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A custom deployment configuration a live group names cannot be deleted; once the group moves
    to another configuration it deletes, and the deleted name can no longer be assigned.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-configurations-delete.html
    """
    cd = ctx.client("codedeploy")
    role_arn = _service_role(ctx)
    app = ctx.unique_name("sim2real-cdcfguse-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))

    config = ctx.unique_name("sim2real-cfg-")
    config_id = cd.create_deployment_config(
        deploymentConfigName=config,
        computePlatform="Server",
        minimumHealthyHosts={"type": "HOST_COUNT", "value": 1},
    )["deploymentConfigId"]
    assert _UUID.fullmatch(config_id or ""), f"deploymentConfigId is not a UUID: {config_id!r}"
    ctx.on_cleanup(_teardown(lambda: cd.delete_deployment_config(deploymentConfigName=config),
                             "DeploymentConfigDoesNotExistException"))

    group = ctx.unique_name("sim2real-dg-")
    group_id = _create_group(ctx, cd, app, group, role_arn, config)
    assert _UUID.fullmatch(group_id or ""), f"deploymentGroupId is not a UUID: {group_id!r}"

    code, message = _client_error(lambda: cd.delete_deployment_config(deploymentConfigName=config))
    assert (code, message) == (
        "DeploymentConfigInUseException",
        f"Deployment configuration {config_id} is in use by Deployment Group {group_id}",
    ), (
        f"deleting a configuration a group names gave {(code, message)!r}"
    )
    kept = cd.get_deployment_config(deploymentConfigName=config)["deploymentConfigInfo"]
    assert kept["deploymentConfigId"] == config_id, (
        f"the refused delete must leave the configuration readable, got {kept!r}"
    )

    cd.update_deployment_group(
        applicationName=app,
        currentDeploymentGroupName=group,
        deploymentConfigName="CodeDeployDefault.OneAtATime",
    )
    moved = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    assert moved["deploymentGroupInfo"]["deploymentConfigName"] == "CodeDeployDefault.OneAtATime", (
        f"the group did not move off the custom configuration: {moved['deploymentGroupInfo']!r}"
    )

    cd.delete_deployment_config(deploymentConfigName=config)
    code, message = _client_error(lambda: cd.get_deployment_config(deploymentConfigName=config))
    assert (code, message) == (
        "DeploymentConfigDoesNotExistException",
        f"No deployment configuration found for name: {config}",
    ), (
        f"reading the deleted configuration gave {(code, message)!r}"
    )
    code, message = _client_error(lambda: cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=group, deploymentConfigName=config
    ))
    assert (code, message) == (
        "DeploymentConfigDoesNotExistException",
        f"No deployment configuration found for name: {config}",
    ), (
        f"assigning the deleted configuration to the group gave {(code, message)!r}"
    )
    after = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    assert after["deploymentGroupInfo"]["deploymentConfigName"] == "CodeDeployDefault.OneAtATime", (
        f"the refused update changed the group: {after['deploymentGroupInfo']!r}"
    )
    assert after["deploymentGroupInfo"]["deploymentGroupId"] == group_id, (
        "the group must keep its id across updates"
    )


def _create_group(ctx, cd, app, name, role_arn, config) -> str:
    """Create an on-premises group naming ``config``, retrying while the new role propagates."""
    for attempt in range(10):
        try:
            group_id = cd.create_deployment_group(
                applicationName=app,
                deploymentGroupName=name,
                serviceRoleArn=role_arn,
                deploymentConfigName=config,
                onPremisesInstanceTagFilters=[
                    {"Key": "sim2real-group", "Value": name, "Type": "KEY_AND_VALUE"}
                ],
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["deploymentGroupId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))
    return group_id


def _service_role(ctx) -> str:
    """A role CodeDeploy can assume, with the reads an on-premises group's deployments make."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cdcfguse-role-")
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


def _client_error(call):
    """(code, message) of the refusal; a success raises, since AWS refuses this call."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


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
